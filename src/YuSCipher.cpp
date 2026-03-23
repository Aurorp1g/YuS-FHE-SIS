#include "YuSCipher.h"
#include <algorithm>
#include <random>
#include <sstream>
#include <iomanip>

const std::vector<std::vector<uint8_t>> YuSCipher::LINEAR_MATRIX = YuSCipher::generateLinearMatrix();

std::vector<std::vector<uint8_t>> YuSCipher::generateLinearMatrix() {
    std::vector<std::vector<uint8_t>> M(YUS_STATE_SIZE, std::vector<uint8_t>(YUS_STATE_SIZE, 0));
    
    for (int i = 0; i < YUS_STATE_SIZE; ++i) {
        M[i][i] = 1;
    }
    
    std::vector<std::pair<int, int>> extraOnes = {
        {0, 1}, {1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 6},
        {6, 7}, {7, 8}, {8, 9}, {9, 10}, {10, 11}, {11, 12},
        {12, 13}, {13, 14}, {14, 15}, {15, 16}, {16, 17}, {17, 18},
        {18, 19}, {19, 20}, {20, 21}, {21, 22}, {22, 23}, {23, 24},
        {24, 25}, {25, 26}, {26, 27}, {27, 28}, {28, 29}, {29, 30},
        {30, 31}, {31, 32}, {32, 33}, {33, 34}, {34, 35},
        {0, 35}, {0, 18}, {18, 6}, {6, 24}, {24, 12},
        {1, 19}, {19, 7}, {7, 25}, {25, 13}, {13, 1},
        {2, 20}, {20, 8}, {8, 26}, {26, 14}, {14, 2},
        {3, 21}, {21, 9}, {9, 27}, {27, 15}, {15, 3},
        {4, 22}, {22, 10}, {10, 28}, {28, 16}, {16, 4},
        {5, 23}, {23, 11}, {11, 29}, {29, 17}, {17, 5}
    };
    
    for (const auto& [row, col] : extraOnes) {
        if (row < YUS_STATE_SIZE && col < YUS_STATE_SIZE) {
            M[row][col] = 1;
        }
    }
    
    return M;
}

YuSCipher::YuSCipher(const std::vector<int64_t>& key, int64_t modP, int rounds)
    : modP_(modP), rounds_(rounds), counter_(0), nonce_(0) {
    
    if (key.size() != YUS_KEY_SIZE) {
        throw std::invalid_argument("Key must be exactly 36 words");
    }
    
    key_ = key;
    deriveRoundConstants();
}

void YuSCipher::deriveRoundConstants() {
    roundConstants_.resize(rounds_, std::vector<int64_t>(YUS_STATE_SIZE, 0));
    
    std::mt19937_64 rng(123456789);
    std::uniform_int_distribution<int64_t> dist(0, modP_ - 1);
    
    for (int r = 0; r < rounds_; ++r) {
        uint64_t seed = nonce_ ^ (static_cast<uint64_t>(r) << 48) ^ (counter_ << 32);
        std::mt19937_64 localRng(seed);
        
        for (int i = 0; i < YUS_STATE_SIZE; ++i) {
            roundConstants_[r][i] = dist(localRng);
        }
    }
}

std::array<int64_t, 3> YuSCipher::evalSBox(int64_t x0, int64_t x1, int64_t x2, int64_t modP) {
    int64_t y0 = x0 % modP;
    int64_t y1 = (x0 * x2 + x1) % modP;
    int64_t y2 = (-x0 * x1 + x0 * x2 + x2) % modP;
    
    y0 = (y0 + modP) % modP;
    y1 = (y1 + modP) % modP;
    y2 = (y2 + modP) % modP;
    
    return {y0, y1, y2};
}

bool YuSCipher::verifyPermutation(int64_t modP) {
    std::vector<bool> seen(modP * modP * modP, false);
    int64_t count = 0;
    
    for (int64_t x0 = 0; x0 < modP; ++x0) {
        for (int64_t x1 = 0; x1 < modP; ++x1) {
            for (int64_t x2 = 0; x2 < modP; ++x2) {
                auto [y0, y1, y2] = evalSBox(x0, x1, x2, modP);
                int64_t idx = (y0 * modP + y1) * modP + y2;
                
                if (seen[idx]) {
                    std::cout << "Collision detected at (" << x0 << "," << x1 << "," << x2 << ") -> (" 
                              << y0 << "," << y1 << "," << y2 << ")\n";
                    return false;
                }
                seen[idx] = true;
                count++;
            }
        }
    }
    
    return count == modP * modP * modP;
}

void YuSCipher::resetCounter(uint64_t nonce, uint64_t counter) {
    nonce_ = nonce;
    counter_ = counter;
    deriveRoundConstants();
}

void YuSCipher::addRoundKey(std::vector<int64_t>& state, int round) {
    if (round >= rounds_) return;
    
    for (int i = 0; i < YUS_STATE_SIZE; ++i) {
        state[i] = (state[i] + roundConstants_[round][i]) % modP_;
    }
}

void YuSCipher::applySBoxLayer(std::vector<int64_t>& state) {
    for (int i = 0; i < YUS_SBOX_NUM; ++i) {
        int idx = i * 3;
        auto [y0, y1, y2] = evalSBox(state[idx], state[idx + 1], state[idx + 2], modP_);
        state[idx] = y0;
        state[idx + 1] = y1;
        state[idx + 2] = y2;
    }
}

void YuSCipher::applyLinearLayer(std::vector<int64_t>& state) {
    const auto& M = LINEAR_MATRIX;
    std::vector<int64_t> newState(YUS_STATE_SIZE, 0);
    
    for (int i = 0; i < YUS_STATE_SIZE; ++i) {
        int64_t sum = 0;
        for (int j = 0; j < YUS_STATE_SIZE; ++j) {
            if (M[i][j]) {
                sum += state[j];
            }
        }
        newState[i] = sum % modP_;
    }
    
    state = std::move(newState);
}

std::vector<int64_t> YuSCipher::nextKeystreamBlock() {
    std::vector<int64_t> state = key_;
    
    uint64_t ctr = counter_++;
    for (int i = 0; i < 8; ++i) {
        state[i] = (state[i] ^ ((ctr >> (i * 8)) & 0xFF)) % modP_;
    }
    
    for (int r = 0; r < rounds_; ++r) {
        addRoundKey(state, r);
        applySBoxLayer(state);
        applyLinearLayer(state);
    }
    
    std::vector<int64_t> output(YUS_OUTPUT_SIZE);
    for (int i = 0; i < YUS_OUTPUT_SIZE; ++i) {
        output[i] = state[i] % modP_;
    }
    
    return output;
}

const std::vector<std::vector<uint8_t>>& YuSCipher::getLinearMatrix() {
    return LINEAR_MATRIX;
}