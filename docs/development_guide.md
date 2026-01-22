# AuraCrypt 开发指南

## 开发环境设置

### 1. Python环境

```bash
# 推荐使用Python 3.8或更高版本
python --version

# 创建虚拟环境
python -m venv venv

# 激活虚拟环境
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate
```

### 2. 安装依赖

```bash
pip install -r requirements.txt
```

### 3. 开发工具推荐

- **IDE**: VS Code (推荐) 或 PyCharm
- **代码格式化**: black
- **代码检查**: pylint
- **安全扫描**: bandit

## 项目开发任务分配

### 张明 - 架构师/ECC专家

**任务列表**:
- [x] 系统架构设计
- [x] 接口规范定义
- [x] ECDH核心模块实现 (`src/core/ecdh_engine.py`)
- [ ] ECDSA签名模块实现 (`src/core/ecdsa_signer.py`)
- [ ] 集成测试框架搭建
- [ ] 架构文档完善

**当前进度**: 40%

**下一步**:
1. 实现ECDSA签名模块
2. 编写ECDH/ECDSA集成测试
3. 设计传输包格式

---

### 李华 - 加密工程师

**任务列表**:
- [ ] AES-GCM加密模块实现 (`src/core/aes_gcm_encryptor.py`)
- [ ] HKDF密钥派生模块实现 (`src/core/kdf.py`)
- [ ] 大文件分块加密处理 (`src/utils/file_processor.py`)
- [ ] 性能优化
- [ ] 性能测试报告

**当前进度**: 0%

**下一步**:
1. 实现AES-GCM加密模块
2. 实现HKDF密钥派生
3. 设计文件分块加密方案

---

### 王芳 - 全栈开发

**任务列表**:
- [ ] GUI主窗口实现 (`src/gui/main_window.py`)
- [ ] 密钥管理标签页 (`src/gui/key_management_tab.py`)
- [ ] 加密传输标签页 (`src/gui/encryption_tab.py`)
- [ ] 数字签名标签页 (`src/gui/signature_tab.py`)
- [ ] 业务逻辑控制器 (`src/protocol/controller.py`)
- [ ] 模块集成

**当前进度**: 0%

**下一步**:
1. 学习CustomTkinter框架
2. 设计UI原型
3. 实现主窗口框架

---

### 陈静 - 质量保障

**任务列表**:
- [x] ECDH模块单元测试 (`tests/test_ecdh.py`)
- [ ] AES-GCM模块单元测试
- [ ] ECDSA模块单元测试
- [ ] HKDF模块单元测试
- [ ] 集成测试
- [ ] 安全静态分析 (bandit)
- [ ] 测试覆盖率报告

**当前进度**: 10%

**下一步**:
1. 完善ECDH测试用例
2. 编写其他模块的单元测试
3. 执行安全扫描

---

### 赵强 - 文档与演示

**任务列表**:
- [x] 项目README (`README.md`)
- [x] 架构设计文档 (`docs/architecture.md`)
- [x] 开发指南 (`docs/development_guide.md`)
- [ ] API接口文档 (`docs/api_reference.md`)
- [ ] 用户操作手册 (`docs/user_manual.md`)
- [ ] 系统安装部署文档
- [ ] 演示PPT
- [ ] 演示视频脚本

**当前进度**: 30%

**下一步**:
1. 编写API接口文档
2. 编写用户操作手册
3. 准备演示材料

## 代码规范

### 命名规范

- **类名**: PascalCase (如 `ECDHEngine`)
- **函数名**: snake_case (如 `generate_keypair`)
- **常量**: UPPER_SNAKE_CASE (如 `MAX_KEY_SIZE`)
- **私有成员**: _leading_underscore

### 文档字符串

所有公开的函数和类都需要文档字符串:

```python
def generate_keypair(self) -> Tuple[PrivateKey, PublicKey]:
    """
    Generate an ephemeral ECC key pair.

    Returns:
        Tuple of (private_key, public_key)

    Raises:
        ValueError: If key generation fails
    """
    pass
```

### 类型注解

推荐使用类型注解:

```python
from typing import Tuple

def encrypt(self, plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypt plaintext, returns (iv, ciphertext, tag)"""
    pass
```

## 测试规范

### 单元测试

每个模块都应有对应的测试文件:

```
src/core/ecdh_engine.py -> tests/test_ecdh.py
src/core/aes_gcm_encryptor.py -> tests/test_aes_gcm.py
```

### 测试覆盖率

目标覆盖率: >= 90%

运行测试:
```bash
pytest tests/ -v --cov=src --cov-report=html
```

## Git工作流

### 分支策略

- `main`: 主分支，稳定版本
- `develop`: 开发分支
- `feature/*`: 功能分支
- `bugfix/*`: 修复分支

### 提交规范

```
<type>: <subject>

<body>

<footer>
```

Type类型:
- `feat`: 新功能
- `fix`: Bug修复
- `docs`: 文档更新
- `test`: 测试
- `refactor`: 重构

示例:
```
feat: implement ECDH key exchange

Add complete ECDH implementation with support for
secp256r1, secp384r1, and secp521r1 curves.

Closes #1
```

## 集成流程

### 每日集成

1. 所有成员提交代码到feature分支
2. 运行本地测试: `pytest tests/`
3. 创建Pull Request到develop分支
4. 代码审查通过后合并

### 每周集成

1. 周五下午进行集成测试
2. 演示各模块功能
3. 调整接口规范（如有需要）

## 发布流程

### 版本号规范

语义化版本: `MAJOR.MINOR.PATCH`

- `MAJOR`: 重大变更，不兼容
- `MINOR`: 新功能，向后兼容
- `PATCH`: Bug修复，向后兼容

### 发布检查清单

- [ ] 所有测试通过
- [ ] 代码格式化 (black)
- [ ] 代码检查 (pylint)
- [ ] 安全扫描 (bandit)
- [ ] 文档更新
- [ ] 变更日志更新

## 常见问题

### Q1: cryptography库API不熟悉?

A: 查阅官方文档: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/

### Q2: 如何测试ECDH功能?

A: 运行: `python src/core/ecdh_engine.py` 或 `pytest tests/test_ecdh.py`

### Q3: CustomTkinter怎么安装?

A: `pip install customtkinter`，文档: https://customtkinter.tomschimansky.com/

### Q4: 如何运行安全扫描?

A: `bandit -r src/`，检查高危漏洞

## 联系方式

- **技术问题**: 在团队群内讨论
- **代码审查**: 提交Pull Request
- **紧急问题**: 联系小组组长

## 参考资源

- [Python Cryptography Library](https://cryptography.io/)
- [CustomTkinter Documentation](https://customtkinter.tomschimansky.com/)
- [PyTest Documentation](https://docs.pytest.org/)
- [NIST FIPS 186-4](https://csrc.nist.gov/publications/detail/fips/186/4/final)
