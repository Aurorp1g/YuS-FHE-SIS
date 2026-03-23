# YuS-FHE-SIS: 基于FHE友好流密码的高效秘密图像共享

**版本**: v2.0  
**架构**: Shamir + YuS 混合三层架构  
**基准论文**: *YuS: A FHE-friendly Stream Cipher Based on New Quadratic Permutations* (IEEE TIT 2025)

---

## 项目概述

本项目实现了一种**恒定FHE深度**的秘密图像共享(SIS)方案，将传统Shamir门限方案与YuS流密码相结合，解决了全同态加密中拉格朗日插值深度随门限线性增长的性能瓶颈。

```
┌─────────────────────────────────────────┐
│  应用层：Secret Image Sharing (SIS)      │
│  - 接口：getShareByYuS / recoryShareYuS  │
│  - 特性：保持 (k,n) 阈值恢复能力           │
├─────────────────────────────────────────┤
│  密码层：混合架构（Shamir + YuS）         │
│  ├─ Shamir：明文域分片与插值（零FHE深度）  │
│  └─ YuS：FHE域流密码掩码（恒定5-6轮深度）  │
├─────────────────────────────────────────┤
│  FHE层：BFV（SEAL 4.1.2）                │
│  - 载体：加密share内容                    │
│  - 优势：BatchEncoder批处理，mod 251精确  │
└─────────────────────────────────────────┘
```

---

## 核心优化

| 指标 | 传统方案 (旧架构) | YuS混合方案 (新架构) | 提升 |
|:---|:---|:---|:---|
| **FHE乘法深度** | $O(k)$ 随门限增长 | **恒定5-6轮** | 与$k$解耦 |
| **噪声消耗** | 随$k$快速耗尽 | 固定预算 | 可预测 |
| **恢复延迟** | 高阶多项式FHE求值 | 流密码评估+明文插值 | **10-100x** |
| **批处理效率** | 受限 | 36字SIMD并行 | 充分利用BFV |

---

## 快速开始

### 依赖
- Microsoft SEAL 4.1.2
- C++17编译器
- CMake 3.12+ (可选)

### 编译
```bash
# CMake
mkdir build && cd build
cmake .. && make
```

## 文件结构

```
include/
├── baseClass.h          # 基础类定义
├── YuSCipher.h          # YuS明文实现
├── YuSFHE.h             # YuS FHE实现
├── cipherProcess.h      # 核心接口(含新旧架构)
├── SealSchme.h          # SEAL工具函数
├── PlainProcess.h       # 明文域处理
├── mymath.h, math_test.h, tools.h

src/
├── baseClass.cpp        # 类实现
├── YuSCipher.cpp        # YuS算法实现
├── YuSFHE.cpp           # FHE集成实现
├── PlainProcess.cpp     # Shamir分片/恢复
├── CKKS.cpp             # 主程序与测试
├── mymath.cpp           # 数学工具
├── math_test.cpp        # FHE辅助函数
└── tools.cpp            # 通用工具

docs/                    # 技术文档
```

---

## 关键设计

### 1. 分层解耦
- **严禁在FHE内执行Shamir插值**（高深度）
- Shamir计算完全在明文域完成
- FHE仅承担YuS流密码评估（浅深度）

### 2. Nonce管理
每份share分配独立nonce，确保密钥流不重复：
```cpp
shares[i].yusNonce = i + 1;  // 必须唯一，否则安全性崩溃
```
