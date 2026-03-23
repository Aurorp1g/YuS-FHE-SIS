#pragma once
#include <vector>
#include <array>
#include <cstdint>
#include <iostream>
#include "tools.h"

constexpr int YUS_STATE_SIZE = 36;
constexpr int YUS_SBOX_NUM = 12;
constexpr int YUS_OUTPUT_SIZE = 24;
constexpr int YUS_ROUNDS_80 = 5;
constexpr int YUS_ROUNDS_128 = 6;
constexpr int YUS_KEY_SIZE = 36;
constexpr int64_t YUS_MODP = 251;

struct YuSParams {
    static constexpr int STATE_SIZE = YUS_STATE_SIZE;
    static constexpr int SBOX_NUM = YUS_SBOX_NUM;
    static constexpr int OUTPUT_SIZE = YUS_OUTPUT_SIZE;
    static constexpr int ROUNDS_80 = YUS_ROUNDS_80;
    static constexpr int ROUNDS_128 = YUS_ROUNDS_128;
    static constexpr int KEY_SIZE = YUS_KEY_SIZE;
};

class YuSCipher {
public:
    YuSCipher(const std::vector<int64_t>& key, int64_t modP = YUS_MODP, int rounds = YUS_ROUNDS_80);
    
    std::vector<int64_t> nextKeystreamBlock();
    
    void resetCounter(uint64_t nonce, uint64_t counter = 0);
    
    void applySBoxLayer(std::vector<int64_t>& state);
    
    void applyLinearLayer(std::vector<int64_t>& state);
    
    void addRoundKey(std::vector<int64_t>& state, int round);
    
    static std::array<int64_t, 3> evalSBox(int64_t x0, int64_t x1, int64_t x2, int64_t modP);
    
    static bool verifyPermutation(int64_t modP);
    
    static const std::vector<std::vector<uint8_t>>& getLinearMatrix();

private:
    std::vector<int64_t> key_;
    int64_t modP_;
    int rounds_;
    uint64_t counter_;
    uint64_t nonce_;
    
    std::vector<std::vector<int64_t>> roundConstants_;
    
    void deriveRoundConstants();
    
    static std::vector<std::vector<uint8_t>> generateLinearMatrix();
    static const std::vector<std::vector<uint8_t>> LINEAR_MATRIX;
};