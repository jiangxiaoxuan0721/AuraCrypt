# AuraCrypt System Architecture

## Overview

AuraCrypt采用分层架构设计，从上到下分为四层：

1. **用户界面层 (Presentation Layer)**
2. **业务逻辑层 (Business Logic Layer)**
3. **密码学核心层 (Cryptography Core Layer)**
4. **数据存储层 (Data Storage Layer)**

## Layer Details

### 1. 用户界面层

**职责**: 提供友好的图形用户界面，处理用户输入和显示

**组件**:
- `MainWindow`: 主窗口框架
- `KeyManagementTab`: 密钥管理标签页
- `EncryptionTab`: 加密传输标签页
- `SignatureTab`: 数字签名标签页

**技术栈**: CustomTkinter (基于Tkinter)

### 2. 业务逻辑层

**职责**: 协调各模块，实现安全协议流程

**组件**:
- `SecurityProtocol`: 安全协议引擎
- `KeyManager`: 密钥生命周期管理
- `FileProcessor`: 文件加密/解密处理

**核心流程**:
```
发送方:
  1. 生成临时ECC密钥对 (E_priv, E_pub)
  2. ECDH计算共享密钥 = ECDH(E_priv, R_pub)
  3. HKDF派生: 加密密钥 | IV
  4. AES-GCM加密: (IV, 密文, 标签)
  5. ECDSA签名: Sign(E_pub || 密文哈希)
  6. 组装传输包: [版本][E_pub][密文][标签][签名]

接收方:
  1. 解析传输包
  2. ECDSA验签
  3. ECDH计算共享密钥 = ECDH(R_priv, E_pub)
  4. HKDF派生相同密钥材料
  5. AES-GCM解密并验证标签
  6. 输出明文
```

### 3. 密码学核心层

**职责**: 实现所有密码学算法

**组件**:
- `ECDHEngine`: ECDH密钥交换
- `ECDSASigner`: ECDSA数字签名
- `AESGCMEncryptor`: AES-GCM认证加密
- `HKDFDeriver`: HKDF密钥派生
- `SecureRNG`: 安全随机数生成

**技术栈**: Python cryptography库

### 4. 数据存储层

**职责**: 存储密钥、配置和日志

**存储格式**:
- 密钥文件: PEM格式
- 配置文件: JSON格式
- 日志文件: 文本格式

## 接口规范

### IKeyExchange
```python
class IKeyExchange:
    def generate_keypair(self) -> tuple[PrivateKey, PublicKey]:
        """Generate ephemeral ECC key pair"""
        pass

    def compute_shared_secret(self, priv_key, peer_pub_key) -> bytes:
        """Compute ECDH shared secret"""
        pass
```

### ISigner
```python
class ISigner:
    def sign(self, message: bytes, private_key) -> bytes:
        """Sign message using ECDSA"""
        pass

    def verify(self, message: bytes, signature: bytes, public_key) -> bool:
        """Verify ECDSA signature"""
        pass
```

### IEncryptor
```python
class IEncryptor:
    def encrypt(self, plaintext: bytes, key: bytes, aad: bytes = None) -> tuple:
        """Encrypt data, returns (iv, ciphertext, tag)"""
        pass

    def decrypt(self, iv: bytes, ciphertext: bytes, tag: bytes,
                key: bytes, aad: bytes = None) -> bytes:
        """Decrypt data"""
        pass
```

## 安全考虑

1. **前向安全性**: 使用临时密钥对进行ECDH密钥交换
2. **密钥分离**: HKDF派生不同用途的密钥
3. **认证加密**: AES-GCM同时提供机密性和完整性
4. **数字签名**: ECDSA提供身份认证和不可否认性
5. **随机数**: 使用密码学安全的随机数生成器
