#pragma once
#include "seal/seal.h"
#include "YuSCipher.h"
#include <memory>
#include <vector>

class YuSFHEProcessor {
public:
    YuSFHEProcessor(std::shared_ptr<seal::SEALContext> context,
                    const seal::GaloisKeys& gal_keys,
                    int64_t modP = YUS_MODP);
    
    std::vector<seal::Ciphertext> evalRound(
        const std::vector<seal::Ciphertext>& encState,
        const std::vector<seal::Ciphertext>& encRoundKey,
        seal::Evaluator& evaluator,
        seal::RelinKeys& relin_keys);
    
    std::vector<seal::Ciphertext> evalYuSMultiBlock(
        const std::vector<seal::Ciphertext>& encKey,
        uint64_t nonceStart,
        int blockCount,
        seal::Encryptor& encryptor,
        seal::Evaluator& evaluator,
        seal::BatchEncoder& encoder);
    
    seal::Ciphertext homomorphicUnmask(
        const seal::Ciphertext& encryptedShare,
        const std::vector<seal::Ciphertext>& keystream,
        seal::Evaluator& evaluator);
    
    seal::Ciphertext homomorphicMask(
        const seal::Ciphertext& plainShare,
        const std::vector<seal::Ciphertext>& keystream,
        seal::Evaluator& evaluator);
    
    std::vector<seal::Ciphertext> encryptKeystream(
        const std::vector<int64_t>& plainKeystream,
        seal::Encryptor& encryptor,
        seal::BatchEncoder& encoder);

private:
    void evalSBox(seal::Ciphertext& out0,
                   seal::Ciphertext& out1,
                   seal::Ciphertext& out2,
                   const seal::Ciphertext& in0,
                   const seal::Ciphertext& in1,
                   const seal::Ciphertext& in2,
                   seal::Evaluator& evaluator,
                   seal::RelinKeys& relin_keys);
    
    void evalLinearLayer(std::vector<seal::Ciphertext>& state,
                         seal::Evaluator& evaluator,
                         seal::GaloisKeys& gal_keys);
    
    std::shared_ptr<seal::SEALContext> context_;
    seal::GaloisKeys gal_keys_;
    int64_t modP_;
    int rounds_;
};