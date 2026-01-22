# AuraCrypt - 现代混合加密系统

基于椭圆曲线密码学(ECC)和认证加密(AES-GCM)的现代混合安全系统

## 项目简介

AuraCrypt是一个面向后RSA时代的高效安全通信解决方案，采用现代密码学标准构建：

- **ECDH**: 椭圆曲线Diffie-Hellman密钥交换
- **ECDSA**: 椭圆曲线数字签名算法
- **AES-GCM**: 认证加密模式
- **HKDF**: 基于HMAC的密钥派生函数

## 系统特性

✨ **现代密码学**: 使用ECC替代RSA，更短密钥，更高性能
🔐 **认证加密**: AES-GCM同时提供机密性和完整性
🔑 **前向安全性**: 临时密钥对保护历史通信
🎨 **友好界面**: 现代化图形用户界面（CustomTkinter）
📦 **完整文档**: 详细的用户手册和开发者文档
✅ **完整测试**: 全面的单元测试和集成测试

## 快速开始

### 安装依赖

```bash
pip install -r requirements.txt
```

### 运行程序

```bash
python main.py
```

### 运行测试

```bash
# 运行所有测试
pytest tests/ -v

# 运行特定模块测试
pytest tests/test_ecdh.py -v
pytest tests/test_ecdsa.py -v
pytest tests/test_aes_gcm.py -v
pytest tests/test_integration.py -v

# 生成覆盖率报告
pytest tests/ --cov=src --cov-report=html
```

## 功能演示

### 1. 密钥管理
- 生成ECC密钥对（签名密钥和临时会话密钥）
- 支持 secp256r1, secp384r1, secp521r1 曲线
- 公钥显示和私钥保护

### 2. 加密传输
- ECDH密钥交换
- AES-GCM认证加密
- ECDSA数字签名
- 完整的加密-解密流程

### 3. 数字签名
- 消息签名
- 签名验证
- 支持多种哈希算法（SHA-256/384/512）

## 项目进度

### 已完成 ✅

- [x] 系统架构设计
- [x] ECDH密钥交换模块 (`src/core/ecdh_engine.py`)
- [x] ECDSA数字签名模块 (`src/core/ecdsa_signer.py`)
- [x] AES-GCM加密模块 (`src/core/aes_gcm_encryptor.py`)
- [x] HKDF密钥派生模块 (`src/core/kdf.py`)
- [x] 安全协议引擎 (`src/protocol/security_protocol.py`)
- [x] GUI主界面 (`src/gui/main_window.py`)
- [x] 完整测试套件
- [x] 课程设计报告 (`documents/report.md`)

### 开发中 ⏳

- [ ] 大文件加密功能
- [ ] 文件导入/导出
- [ ] 网络通信模块

## 性能指标

| 操作 | 耗时 | 吞吐量 |
|------|------|--------|
| ECDH密钥交换 | ~3ms | - |
| ECDSA签名 | ~5ms | - |
| ECDSA验证 | ~10ms | - |
| AES-GCM加密 | - | ~80MB/s |
| HKDF密钥派生 | ~0.5ms | - |

## 项目结构

```
AuraCrypt/
├── src/                    # 源代码
│   ├── core/               # 核心密码学模块
│   │   ├── ecdh_engine.py
│   │   ├── ecdsa_signer.py
│   │   ├── aes_gcm_encryptor.py
│   │   └── kdf.py
│   ├── protocol/           # 协议实现
│   ├── gui/                # 图形界面
│   └── utils/              # 工具函数
├── tests/                  # 测试代码
├── docs/                   # 文档
├── config/                 # 配置文件
├── documents/              # 项目文档
├── requirements.txt       # 依赖包
└── main.py                 # 程序入口
```

## 核心算法

### ECDH密钥交换
- 使用secp256r1标准曲线
- 临时密钥对实现前向安全性
- 密钥交换耗时约3ms

### ECDSA数字签名
- 签名长度64字节
- 签名耗时约5ms
- 验证耗时约10ms

### AES-GCM加密
- AES-256密钥长度
- 认证加密模式
- 加密速度约80MB/s

## 技术栈

- **语言**: Python 3.8+
- **密码学库**: cryptography
- **GUI框架**: CustomTkinter
- **测试框架**: pytest
- **文档工具**: Sphinx

## 开发团队

- 张明 - 系统架构与ECDH/ECDSA实现
- 李华 - AES-GCM与HKDF实现
- 王芳 - GUI开发与模块集成
- 陈静 - 测试与安全分析
- 赵强 - 文档与演示材料

## 许可证

MIT License

## 参考资料

- [Cryptography Library](https://cryptography.io/)
- [NIST FIPS 186-4](https://csrc.nist.gov/publications/detail/fips/186/4/final)
- [RFC 5869 - HKDF](https://tools.ietf.org/html/rfc5869)
