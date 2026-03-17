# autohttps

用 Python 调用 Let's Encrypt ACME v2，自动完成 `DNS-01` 验证并申请通配符证书。

当前实现:

- 支持 `*.example.com` 通配符证书申请
- 默认同时把根域名 `example.com` 加进同一张证书
- 通过 Cloudflare API 自动创建和清理 `_acme-challenge` TXT 记录
- 自动生成并保存账户私钥、证书私钥、`fullchain.pem`、`cert.pem`、`chain.pem`
- 支持 Let's Encrypt `staging` 和 `production`

注意:

- Let's Encrypt 不能“帮你获取通配符域名”，它只能给你已经拥有控制权的域名签发通配符证书
- 通配符证书必须使用 `DNS-01` 挑战，不能用 `HTTP-01`

## 目录结构

```text
autohttps/
├─ autohttps/
│  ├─ __init__.py
│  ├─ __main__.py
│  ├─ config.py
│  ├─ issuer.py
│  └─ dns/
│     ├─ __init__.py
│     ├─ base.py
│     └─ cloudflare.py
├─ .env.example
├─ README.md
└─ requirements.txt
```

## 安装

先安装 Python 3.10+，再执行:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 配置

把 `.env.example` 复制成 `.env` 后修改:

```dotenv
DOMAIN=example.com
EMAIL=admin@example.com
DNS_PROVIDER=cloudflare
CF_API_TOKEN=your_cloudflare_api_token
CF_ZONE_ID=
STAGING=true
INCLUDE_APEX=true
PROPAGATION_TIMEOUT=600
PROPAGATION_INTERVAL=15
DNS_RESOLVERS=1.1.1.1,8.8.8.8
OUTPUT_DIR=output/example.com
```

Cloudflare API Token 至少需要:

- `Zone:DNS:Edit`
- `Zone:Zone:Read`

如果你已经知道 `Zone ID`，可以直接填 `CF_ZONE_ID`，这样可以减少一次自动发现。

## 运行

先建议走 staging，避免一开始就碰到正式环境限流:

```powershell
python -m autohttps --domain example.com --email admin@example.com --staging
```

确认成功后再切正式环境:

```powershell
python -m autohttps --domain example.com --email admin@example.com --production
```

如果你只想申请通配符而不带根域名:

```powershell
python -m autohttps --domain example.com --skip-apex --production
```

如果还想把别的 SAN 一起放进证书:

```powershell
python -m autohttps --domain example.com --additional-domain api.example.com --production
```

## 输出

默认输出到 `output/<domain>/`:

- `account.key.pem`: Let's Encrypt 账户私钥
- `account.json`: 账户和签发元数据
- `privkey.pem`: 证书私钥
- `cert.pem`: 叶子证书
- `chain.pem`: 中间证书链
- `fullchain.pem`: 完整证书链
- `issue.json`: 本次签发信息

## 常见问题

### 1. 为什么必须用 DNS API

Let's Encrypt 官方要求通配符证书只能走 `DNS-01`，所以程序必须能自动写入 `_acme-challenge` TXT 记录。

### 2. 为什么要等 DNS 传播

TXT 记录刚创建后，公共解析器和 Let's Encrypt 不一定立刻可见。程序会轮询 `1.1.1.1` 和 `8.8.8.8`，确认记录已经对外可见后再提交挑战。

### 3. 根域名和通配符为什么要一起申请

`*.example.com` 不能覆盖 `example.com`，所以大多数场景都会一起放进同一张证书。

## 已知范围

当前代码只内置了 Cloudflare DNS Provider。后续如果你想接阿里云 DNS、腾讯云 DNS 或 Route53，可以继续沿着 `autohttps/dns/base.py` 的接口加新的 provider。
#   a u t o h t t p s 
 
 