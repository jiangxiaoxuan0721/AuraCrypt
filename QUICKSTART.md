# AuraCrypt 快速使用指南

## 安装

```bash
# 安装依赖
pip install -r requirements.txt
```

主要依赖：
- `cryptography` - 密码学库
- `customtkinter` - 现代化GUI框架
- `pytest` - 测试框架

---

## 运行方式

### 1. 图形界面模式（推荐）

```bash
python main.py
```

界面包含三个标签页：

#### 🔑 密钥管理标签页
1. 选择密钥类型（Signing 或 Ephemeral）
2. 点击"Generate Key Pair"生成密钥对
3. 查看公钥（hex格式）
4. 点击"Show Private Key"查看私钥（默认隐藏）

#### 🔒 加密传输标签页

**发送方（加密）**：
1. 在"Message"文本框输入消息
2. 点击"Encrypt and Sign"加密并签名
3. 在"Encrypted Packet"查看加密结果（JSON格式）

**接收方（解密）**：
1. 在"Encrypted Packet"粘贴加密数据
2. 点击"Verify and Decrypt"验证并解密
3. 在"Decrypted Message"查看解密结果

#### ✍️ 数字签名标签页

**签名**：
1. 在"Message to sign"输入消息
2. 点击"Sign"生成签名
3. 在"Signature"查看签名（hex格式）

**验证**：
1. 在"Message to sign"输入原始消息
2. 在"Signature"输入签名
3. 点击"Verify"验证签名

---

### 2. 命令行演示模式

```bash
python demo.py
```

演示包含：
- ECDH密钥交换演示
- ECDSA数字签名演示
- AES-GCM加密演示
- HKDF密钥派生演示
- 完整协议演示

---

### 3. 测试模式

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

---

## 代码使用示例

### ECDH密钥交换

```python
from src.core.ecdh_engine import ECDHEngine

# 初始化
ecdh = ECDHEngine('secp256r1')

# 生成密钥对
alice_priv, alice_pub = ecdh.generate_keypair()
bob_priv, bob_pub = ecdh.generate_keypair()

# 交换公钥
alice_pub_bytes = ecdh.serialize_public_key(alice_pub)
bob_pub_bytes = ecdh.serialize_public_key(bob_pub)

# 计算共享密钥
alice_shared = ecdh.compute_shared_secret(
    alice_priv,
    ecdh.deserialize_public_key(bob_pub_bytes)
)
```

### ECDSA数字签名

```python
from src.core.ecdsa_signer import ECDSASigner

# 初始化
signer = ECDSASigner('secp256r1', 'SHA256')

# 生成密钥对
priv_key, pub_key = signer.generate_keypair()

# 签名
message = b"Hello, AuraCrypt!"
signature = signer.sign(message, priv_key)

# 验证
is_valid = signer.verify(message, signature, pub_key)
```

### AES-GCM加密

```python
from src.core.aes_gcm_encryptor import AESGCMEncryptor

# 初始化
encryptor = AESGCMEncryptor(256)
key = encryptor.generate_key()

# 加密
iv, ciphertext, tag = encryptor.encrypt(
    b"Secret message",
    key
)

# 解密
plaintext = encryptor.decrypt(iv, ciphertext, tag, key)
```

### 完整协议

```python
from src.protocol.security_protocol import SecurityProtocol

# 初始化双方
alice = SecurityProtocol('secp256r1', 'SHA256', 256)
bob = SecurityProtocol('secp256r1', 'SHA256', 256)

# 生成签名密钥
alice.generate_signing_keypair()
bob.generate_signing_keypair()

# 交换签名公钥
alice.set_peer_signing_pubkey(bob.signing_keypair[1])
bob.set_peer_signing_pubkey(alice.signing_keypair[1])

# Alice发送加密消息给Bob
message = b"Secret message"
bob_priv, bob_pub = bob.generate_session_keypair()
bob_pub_bytes = alice.ecdh.serialize_public_key(bob_pub)

packet = alice.encrypt_and_sign(message, bob_pub_bytes)

# Bob验证并解密
decrypted = bob.verify_and_decrypt(packet)
```

---

## 常见问题

### Q: 如何解决"ModuleNotFoundError"？

A: 确保已安装所有依赖：
```bash
pip install -r requirements.txt
```

### Q: GUI无法启动？

A: 检查CustomTkinter是否正确安装：
```bash
pip show customtkinter
```

### Q: 如何生成更多密钥？

A: 在GUI的"Key Management"标签页，每次点击"Generate Key Pair"都会生成新的密钥对。

### Q: 支持哪些椭圆曲线？

A: 支持secp256r1、secp384r1、secp521r1三种标准曲线。

### Q: 支持哪些哈希算法？

A: ECDSA支持SHA-256、SHA-384、SHA-512和SHA3-256、SHA3-384、SHA3-512。

---

## 技术支持

- 查看 `PROJECT_STATUS.md` 了解项目完成情况
- 查看 `docs/development_guide.md` 了解开发细节
- 查看 `docs/architecture.md` 了解系统架构
- 查看 `documents/report.md` 查看完整课程设计报告

---

## 项目结构

```
AuraCrypt/
├── main.py                  # 程序入口
├── demo.py                  # 演示脚本
├── requirements.txt          # 依赖包
├── src/
│   ├── core/                # 核心密码学模块
│   │   ├── ecdh_engine.py      # ECDH密钥交换
│   │   ├── ecdsa_signer.py     # ECDSA数字签名
│   │   ├── aes_gcm_encryptor.py # AES-GCM加密
│   │   └── kdf.py             # HKDF密钥派生
│   ├── protocol/            # 安全协议
│   │   └── security_protocol.py
│   ├── gui/                # 图形界面
│   │   └── main_window.py
│   └── utils/              # 工具函数
├── tests/                  # 测试代码
│   ├── test_ecdh.py
│   ├── test_ecdsa.py
│   ├── test_aes_gcm.py
│   └── test_integration.py
├── docs/                   # 文档
└── documents/              # 项目文档
```

---

**祝您使用愉快！** 🎉
