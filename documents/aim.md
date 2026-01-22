优秀的选择！方案一确实是最佳平衡：既有足够的技术深度，又能保证在课程设计时间内完成。下面我为你详细设计这个 **“完全升级版”的现代混合加密系统**。

## 一、系统正式名称

**《基于椭圆曲线密码学与认证加密的现代混合安全系统》**

> 副标题：一个面向后RSA时代的高效安全通信解决方案

## 二、系统架构详细设计

### 2.1 总体架构图

```mermaid
graph TB
    subgraph "用户界面层"
        GUI[图形用户界面]
        CLI[命令行接口<br/>可选]
    end
    
    subgraph "业务逻辑层"
        Protocol[安全协议引擎]
        KeyManager[密钥管理器]
        FileProcessor[文件处理器]
    end
    
    subgraph "密码学核心层"
        ECDH[ECDH密钥交换模块]
        ECDSA[ECDSA签名模块]
        AESGCM[AES-GCM加密模块]
        KDF[密钥派生模块<br/>HKDF]
        RNG[安全随机数生成器]
    end
    
    subgraph "数据存储层"
        KeyStore[密钥存储<br/>JSON/加密文件]
        Config[配置文件]
        Logs[操作日志]
    end
    
    GUI --> Protocol
    Protocol --> ECDH
    Protocol --> ECDSA
    Protocol --> AESGCM
    Protocol --> KDF
    KeyManager --> KeyStore
    FileProcessor --> AESGCM
    
    style GUI fill:#e1f5fe
    style Protocol fill:#f3e5f5
    style ECDH fill:#c8e6c9
    style AESGCM fill:#fff3e0
```

### 2.2 核心协议流程

#### 发送方流程：
```
1. 密钥生成阶段：
   生成临时ECC密钥对 (E_priv, E_pub)
   
2. 密钥协商阶段：
   使用ECDH计算共享密钥 = ECDH(E_priv, R_pub)
   使用HKDF派生：加密密钥 | IV | MAC密钥
   
3. 加密阶段：
   使用AES-GCM加密数据，AAD=E_pub
   输出：密文 + 认证标签
   
4. 签名阶段（可选但推荐）：
   使用发送方长期私钥对(E_pub || 密文哈希)签名
   
5. 传输包格式：
   [版本号][E_pub][密文][标签][签名]
```

#### 接收方流程：
```
1. 解析接收包，提取E_pub
2. 验证签名（如果存在）
3. ECDH计算共享密钥 = ECDH(R_priv, E_pub)
4. HKDF派生相同密钥材料
5. AES-GCM解密并验证标签
6. 输出明文或报错
```

## 三、五人详细分工方案

### 3.1 角色与技能匹配

| 成员 | 代号 | 推荐角色 | 所需技能 | 产出物 |
|------|------|----------|----------|--------|
| **1** | **架构师** | 系统设计/协议设计 | 系统思维、密码学基础、UML | 架构文档、接口规范、集成测试 |
| **2** | **ECC专家** | ECDH/ECDSA实现 | 椭圆曲线数学、Python加密库 | ECC核心模块、性能优化 |
| **3** | **加密工程师** | AES-GCM/KDF实现 | 对称加密、流处理、性能调优 | 加密模块、文件处理模块 |
| **4** | **全栈开发** | GUI/业务逻辑 | Python GUI编程、异步编程 | 用户界面、模块集成 |
| **5** | **质量保障** | 测试/文档/演示 | 测试理论、文档编写、演讲 | 测试用例、用户手册、演示材料 |

### 3.2 详细任务分解

#### **成员1：架构师（难度：⭐⭐⭐⭐⭐）**
**核心任务：**
1. 设计系统整体架构和模块划分
2. 定义安全协议规范（消息格式、状态机）
3. 设计API接口规范
```python
# 示例：定义的接口规范
class ISecurityProtocol:
    def key_exchange(self, peer_public_key: bytes) -> KeyMaterial:
        """执行密钥交换，返回密钥材料"""
        pass
    
    def encrypt(self, plaintext: bytes, aad: bytes = None) -> EncryptedPacket:
        """加密数据，返回包含密文、IV、标签的数据包"""
        pass
    
    def decrypt(self, packet: EncryptedPacket) -> bytes:
        """解密数据包，验证完整性"""
        pass
```

**具体交付物：**
- 系统架构设计文档（含UML图）
- 协议规范文档
- 模块接口定义（Python接口文件）
- 集成测试框架

#### **成员2：ECC专家（难度：⭐⭐⭐⭐）**
**核心任务：**
1. 实现ECDH密钥交换模块
2. 实现ECDSA签名/验签模块
3. 选择并实现合适的椭圆曲线（推荐：secp256r1）
4. 密钥序列化/反序列化

**代码示例：**
```python
# ecdh_module.py
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

class ECCEngine:
    def __init__(self, curve=ec.SECP256R1()):
        self.curve = curve
    
    def generate_keypair(self):
        """生成ECC密钥对"""
        private_key = ec.generate_private_key(self.curve)
        public_key = private_key.public_key()
        return private_key, public_key
    
    def serialize_public_key(self, public_key):
        """序列化公钥为bytes"""
        return public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
    
    def ecdh_shared_secret(self, private_key, peer_public_bytes):
        """计算ECDH共享密钥"""
        # 实现ECDH计算
        pass
```

**具体交付物：**
- `ecdh_module.py` - ECDH密钥交换实现
- `ecdsa_module.py` - 数字签名实现
- `key_serializer.py` - 密钥序列化工具
- ECC模块单元测试

#### **成员3：加密工程师（难度：⭐⭐⭐）**
**核心任务：**
1. 实现AES-GCM加密/解密模块
2. 实现HKDF密钥派生函数
3. 文件分块加密处理（支持大文件）
4. 性能优化和内存管理

**代码示例：**
```python
# aes_gcm_module.py
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import os

class AESGCMEncryptor:
    def __init__(self):
        self.iv_length = 12  # 推荐IV长度
    
    def generate_iv(self):
        """生成随机IV"""
        return os.urandom(self.iv_length)
    
    def encrypt(self, plaintext: bytes, key: bytes, aad: bytes = None) -> tuple:
        """AES-GCM加密"""
        iv = self.generate_iv()
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(iv, plaintext, aad)
        return iv, ciphertext
    
    def decrypt(self, iv: bytes, ciphertext: bytes, key: bytes, aad: bytes = None) -> bytes:
        """AES-GCM解密"""
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(iv, ciphertext, aad)
```

**具体交付物：**
- `aes_gcm_module.py` - AES-GCM实现
- `kdf_module.py` - 密钥派生实现
- `file_encryptor.py` - 大文件加密处理
- 性能测试报告

#### **成员4：全栈开发（难度：⭐⭐⭐）**
**核心任务：**
1. 设计并实现图形用户界面
2. 集成各密码学模块
3. 实现业务逻辑控制器
4. 添加文件操作功能

**界面设计示例：**
```
主界面布局：
┌─────────────────────────────────────────────┐
│  [现代混合加密系统]                         │
├─────────────────────────────────────────────┤
│ 标签页1: 密钥管理                           │
│   [生成密钥对] [导入公钥] [导出密钥]        │
│   ┌─────────────────────────────────────┐  │
│   │ 公钥显示区                          │  │
│   └─────────────────────────────────────┘  │
│                                             │
│ 标签页2: 加密传输                           │
│   发送方: [选择文件] [输入消息]            │
│           [加密并签名] [发送]              │
│   接收方: [接收数据] [验证并解密]          │
│                                             │
│ 标签页3: 数字签名                           │
│   [签名文件] [验证签名]                    │
│                                             │
│ 状态栏: 操作结果实时显示                    │
└─────────────────────────────────────────────┘
```

**具体交付物：**
- `gui_main.py` - 主界面实现
- `controller.py` - 业务逻辑控制器
- `file_dialog.py` - 文件对话框
- 完整的可执行程序

#### **成员5：质量保障（难度：⭐⭐⭐）**
**核心任务：**
1. 编写单元测试和集成测试
2. 创建用户手册和开发者文档
3. 准备演示材料和答辩PPT
4. 进行安全性检查（静态分析）

**测试代码示例：**
```python
# test_ecdh.py
import unittest
from ecdh_module import ECCEngine

class TestECDH(unittest.TestCase):
    def test_key_exchange(self):
        """测试ECDH密钥交换"""
        ecc = ECCEngine()
        
        # 模拟双方
        alice_priv, alice_pub = ecc.generate_keypair()
        bob_priv, bob_pub = ecc.generate_keypair()
        
        # 双方计算共享密钥
        alice_shared = ecc.ecdh_shared_secret(alice_priv, 
                                            ecc.serialize_public_key(bob_pub))
        bob_shared = ecc.ecdh_shared_secret(bob_priv,
                                          ecc.serialize_public_key(alice_pub))
        
        # 应该得到相同的共享密钥
        self.assertEqual(alice_shared, bob_shared)
```

**具体交付物：**
- 完整的测试套件（`tests/`目录）
- 用户操作手册（PDF/HTML）
- 系统安装部署文档
- 演示PPT和演示视频脚本

## 四、开发路线图（4周计划）

### 第1周：设计与基础
```
周一-周二：技术调研与方案确定
  全体会议：确定技术栈，学习ECC基础
  架构师：完成架构设计初稿
  
周三-周五：模块接口定义与开发环境搭建
  架构师：输出接口规范v1.0
  各成员：搭建个人开发环境
  质量保障：建立Git仓库和CI流程
```

### 第2周：核心模块并行开发
```
并行任务：
  ECC专家：实现ECDH和ECDSA核心功能
  加密工程师：实现AES-GCM和HKDF
  全栈开发：设计GUI界面原型
  架构师：编写集成测试框架
  质量保障：编写单元测试模板
  
周五：第一次集成会议
  演示各模块基础功能
  调整接口规范（如有需要）
```

### 第3周：集成与功能完善
```
周一-周三：模块集成
  全栈开发：集成密码学模块到GUI
  架构师：调试协议流程
  所有人：修复接口兼容性问题
  
周四-周五：功能完善
  添加文件加密、密钥管理等功能
  实现错误处理和日志记录
  进行初步系统测试
```

### 第4周：测试与交付
```
周一-周二：全面测试
  质量保障：执行测试套件
  加密工程师：性能测试与优化
  所有人：修复发现的bug
  
周三-周四：文档与演示
  质量保障：完成用户手册
  全栈开发：打包可执行文件
  架构师：撰写技术报告
  
周五：最终评审与演练
  内部演示和评审
  准备答辩材料
```

## 五、技术栈推荐

### 核心开发栈（推荐）：
```yaml
编程语言: Python 3.8+
密码学库: 
  - cryptography >= 3.4 (主要)
  - PyCryptodome (备用)
GUI框架:
  - Tkinter (内置，简单)
  - PyQt5 (更专业，学习曲线陡)
  - CustomTkinter (现代化界面)
  
开发工具:
  - IDE: VS Code with Python扩展
  - 版本控制: Git + GitHub
  - 文档: Sphinx + Markdown
  - 测试: pytest + coverage
  - 打包: PyInstaller
  
代码质量:
  - 代码格式化: black
  - 静态分析: pylint, bandit(安全)
  - 类型检查: mypy (可选)
```

### 目录结构建议：
```
modern_crypto_system/
├── src/                          # 源代码
│   ├── core/                     # 核心密码学模块
│   │   ├── ecdh_engine.py
│   │   ├── ecdsa_signer.py
│   │   ├── aes_gcm_encryptor.py
│   │   └── kdf.py
│   ├── protocol/                 # 协议实现
│   │   ├── security_protocol.py
│   │   └── packet_format.py
│   ├── gui/                      # 图形界面
│   │   ├── main_window.py
│   │   ├── key_manager_tab.py
│   │   └── styles.py
│   └── utils/                    # 工具函数
│       ├── file_utils.py
│       └── logger.py
├── tests/                        # 测试代码
│   ├── test_ecdh.py
│   ├── test_aes_gcm.py
│   └── integration_test.py
├── docs/                         # 文档
│   ├── user_manual.md
│   ├── developer_guide.md
│   └── api_reference.md
├── config/                       # 配置文件
├── requirements.txt              # 依赖包
├── setup.py                      # 安装脚本
└── main.py                       # 程序入口
```

## 六、预期创新点与特色

### 技术特色：
1. **完全基于现代密码学标准**
   - ECC替代RSA（更短密钥，更高性能）
   - AES-GCM提供认证加密（加密+完整性一次完成）
   - HKDF安全密钥派生

2. **安全协议设计**
   - 前向安全性（使用临时密钥）
   - 防重放攻击（时间戳/随机数）
   - 密钥分离（不同用途使用不同密钥）

3. **用户体验优化**
   - 直观的图形界面
   - 详细的错误提示
   - 操作日志记录

### 扩展功能（可选加分项）：
1. **网络通信模块**：实现简单的客户端-服务器通信
2. **密钥托管服务**：加密存储用户密钥
3. **性能监控面板**：实时显示加密速度、内存使用
4. **跨平台支持**：Windows/macOS/Linux

## 七、常见问题与解决方案

### Q1：ECC数学太难理解怎么办？
**A**：作为应用开发者，不需要深入椭圆曲线数学。只需：
1. 理解ECC基本概念（公私钥对、共享密钥计算）
2. 学会使用cryptography库的ECC API
3. 参考NIST标准曲线参数（无需自己定义曲线）

### Q2：如何处理大文件加密？
**A**：采用流式加密（分块处理）：
```python
def encrypt_large_file(input_path, output_path, key, chunk_size=64*1024):
    """分块加密大文件"""
    iv = generate_iv()
    with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
        fout.write(iv)  # 写入IV
        
        while chunk := fin.read(chunk_size):
            encrypted_chunk = aes_gcm_encrypt(chunk, key, iv)
            fout.write(encrypted_chunk)
```

### Q3：如何保证不同模块的兼容性？
**A**：实施严格的接口规范：
1. 定义清晰的函数签名和数据类型
2. 使用Python类型注解
3. 编写接口测试用例
4. 定期进行集成测试

## 八、最终交付物清单

1. **源代码**：完整的Python项目（Git仓库）
2. **可执行程序**：打包好的exe/app（可选）
3. **设计文档**：
   - 系统架构设计说明书
   - 安全协议规范文档
   - API接口文档
4. **用户文档**：
   - 用户操作手册（图文并茂）
   - 安装部署指南
5. **演示材料**：
   - 项目演示PPT
   - 功能演示视频（5-10分钟）
   - 答辩讲稿
6. **测试报告**：
   - 单元测试覆盖率报告
   - 性能测试结果
   - 安全自查报告

---

## 下一步建议

1. **召开团队启动会议**：分配角色，确认技术栈
2. **快速原型验证**：每个成员用1天时间验证自己的技术可行性
3. **制定详细周计划**：基于上述路线图细化每日任务
4. **建立沟通机制**：每日站会+周例会，使用协作工具（如飞书/钉钉）

**需要我为你提供某个具体模块的详细实现代码示例吗？比如完整的ECDH模块实现，或者AES-GCM文件加密的完整代码？**