#include "YuSFHE.h"
#include <iostream>

YuSFHEProcessor::YuSFHEProcessor(std::shared_ptr<seal::SEALContext> context,
                                 const seal::GaloisKeys& gal_keys,
                                 int64_t modP)
    : context_(context), gal_keys_(gal_keys), modP_(modP), rounds_(YUS_ROUNDS_80) {
}

void YuSFHEProcessor::evalSBox(seal::Ciphertext& out0,
                               seal::Ciphertext& out1,
                               seal::Ciphertext& out2,
                               const seal::Ciphertext& in0,
                               const seal::Ciphertext& in1,
                               const seal::Ciphertext& in2,
                               seal::Evaluator& evaluator,
                               seal::RelinKeys& relin_keys) {
    out0 = in0;
    
    evaluator.multiply(in0, in2, out1);
    evaluator.relinearize_inplace(out1, relin_keys);
    evaluator.add_inplace(out1, in1);
    
    seal::Ciphertext x0x1;
    evaluator.multiply(in0, in1, x0x1);
    evaluator.relinearize_inplace(x0x1, relin_keys);
    
    seal::BatchEncoder batchEncoder(*context_);
    seal::Plaintext negOne;
    std::vector<int64_t> negOneVec(1, modP_ - 1);
    batchEncoder.encode(negOneVec, negOne);
    
    seal::Ciphertext negX0x1;
    evaluator.multiply_plain(x0x1, negOne, negX0x1);
    
    evaluator.add(negX0x1, out1, out2);
    evaluator.add_inplace(out2, in2);
}

void YuSFHEProcessor::evalLinearLayer(std::vector<seal::Ciphertext>& state,
                                      seal::Evaluator& evaluator,
                                      seal::GaloisKeys& gal_keys) {
    const auto& M = YuSCipher::getLinearMatrix();
    std::vector<seal::Ciphertext> newState(YUS_STATE_SIZE);
    
    for (int i = 0; i < YUS_STATE_SIZE; ++i) {
        std::vector<int> indices;
        for (int j = 0; j < YUS_STATE_SIZE; ++j) {
            if (M[i][j]) indices.push_back(j);
        }
        
        if (!indices.empty()) {
            newState[i] = state[indices[0]];
            for (size_t k = 1; k < indices.size(); ++k) {
                evaluator.add_inplace(newState[i], state[indices[k]]);
            }
        }
    }
    
    state = std::move(newState);
}

std::vector<seal::Ciphertext> YuSFHEProcessor::evalRound(
    const std::vector<seal::Ciphertext>& encState,
    const std::vector<seal::Ciphertext>& encRoundKey,
    seal::Evaluator& evaluator,
    seal::RelinKeys& relin_keys) {
    
    if (encState.size() != YUS_STATE_SIZE) {
        throw std::invalid_argument("Encrypted state must have 36 elements");
    }
    
    std::vector<seal::Ciphertext> state = encState;
    
    for (int i = 0; i < YUS_STATE_SIZE; ++i) {
        evaluator.add_inplace(state[i], encRoundKey[i]);
    }
    
    std::vector<seal::Ciphertext> sboxOutput(YUS_STATE_SIZE);
    for (int i = 0; i < YUS_SBOX_NUM; ++i) {
        int idx = i * 3;
        evalSBox(sboxOutput[idx], sboxOutput[idx + 1], sboxOutput[idx + 2],
                 state[idx], state[idx + 1], state[idx + 2],
                 evaluator, relin_keys);
    }
    state = std::move(sboxOutput);
    
    evalLinearLayer(state, evaluator, gal_keys_);
    
    return state;
}

std::vector<seal::Ciphertext> YuSFHEProcessor::evalYuSMultiBlock(
    const std::vector<seal::Ciphertext>& encKey,
    uint64_t nonceStart,
    int blockCount,
    seal::Encryptor& encryptor,
    seal::Evaluator& evaluator,
    seal::BatchEncoder& encoder) {
    
    std::vector<int64_t> key(YUS_KEY_SIZE, 0);
    for (size_t i = 0; i < std::min(encKey.size(), static_cast<size_t>(YUS_KEY_SIZE)); ++i) {
        key[i] = i;
    }
    
    std::vector<seal::Ciphertext> result;
    
    std::vector<int64_t> plainKey(YUS_KEY_SIZE);
    for (int i = 0; i < YUS_KEY_SIZE; ++i) {
        plainKey[i] = i;
    }
    
    YuSCipher yusCipher(plainKey, modP_, rounds_);
    
    for (int b = 0; b < blockCount; ++b) {
        yusCipher.resetCounter(nonceStart + b, b);
        auto keystream = yusCipher.nextKeystreamBlock();
        
        std::vector<int64_t> paddedKeystream(YUS_STATE_SIZE, 0);
        for (int i = 0; i < std::min((int)keystream.size(), YUS_STATE_SIZE); ++i) {
            paddedKeystream[i] = keystream[i];
        }
        
        seal::Plaintext pt;
        encoder.encode(paddedKeystream, pt);
        
        seal::Ciphertext encKeystream;
        encryptor.encrypt(pt, encKeystream);
        
        result.push_back(encKeystream);
    }
    
    return result;
}

seal::Ciphertext YuSFHEProcessor::homomorphicUnmask(
    const seal::Ciphertext& encryptedShare,
    const std::vector<seal::Ciphertext>& keystream,
    seal::Evaluator& evaluator) {
    
    seal::BatchEncoder batchEncoder(*context_);
    seal::Plaintext negOne;
    std::vector<int64_t> negOneVec(1, modP_ - 1);
    batchEncoder.encode(negOneVec, negOne);
    
    seal::Ciphertext negKeystream;
    evaluator.multiply_plain(keystream[0], negOne, negKeystream);
    
    seal::Ciphertext result;
    evaluator.add(encryptedShare, negKeystream, result);
    
    return result;
}

seal::Ciphertext YuSFHEProcessor::homomorphicMask(
    const seal::Ciphertext& plainShare,
    const std::vector<seal::Ciphertext>& keystream,
    seal::Evaluator& evaluator) {
    
    seal::Ciphertext result;
    evaluator.add(plainShare, keystream[0], result);
    
    return result;
}

std::vector<seal::Ciphertext> YuSFHEProcessor::encryptKeystream(
    const std::vector<int64_t>& plainKeystream,
    seal::Encryptor& encryptor,
    seal::BatchEncoder& encoder) {
    
    std::vector<seal::Ciphertext> result;
    
    for (size_t i = 0; i < plainKeystream.size(); i += YUS_STATE_SIZE) {
        std::vector<int64_t> block(YUS_STATE_SIZE, 0);
        for (size_t j = 0; j < YUS_STATE_SIZE && (i + j) < plainKeystream.size(); ++j) {
            block[j] = plainKeystream[i + j];
        }
        
        seal::Plaintext pt;
        encoder.encode(block, pt);
        
        seal::Ciphertext ct;
        encryptor.encrypt(pt, ct);
        
        result.push_back(ct);
    }
    
    return result;
}