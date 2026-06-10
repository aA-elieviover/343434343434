# H5 / App 支付对接 API 文档

> 面向 H5 / App 技术对接方。所有接口为 server-to-server 调用，请在**你方服务端**发起，切勿在客户端暴露 `app_secret`。

---

## 1. 基本信息

| 项目 | 说明 |
|---|---|
| 接入凭证 | `app_id` + `app_secret`（由平台后台为你的分部生成） |
| 鉴权方式 | HMAC-SHA256 请求签名（每个请求都要签） |
| 数据格式 | 请求/响应均为 JSON（UTF-8） |
| 金额单位 | **分（最小货币单位）**。如 USD $12.85 = `1285` |
| 字符集 | `external_order_id` 仅允许 `字母 数字 . _ -`，长度 1–128 |

`app_id` / `app_secret` 由平台分配。**`app_secret` 仅出现一次，请妥善保存**；如泄露请联系平台重置。

---

## 2. 请求签名（所有接口通用）

每个请求必须带以下 HTTP 头：

| Header | 说明 |
|---|---|
| `X-App-Id` | 你的 app_id |
| `X-Timestamp` | 当前 Unix 时间戳（秒）。与服务器时间偏差需 **≤ 300 秒** |
| `X-Nonce` | 随机字符串，每个请求唯一（防重放，**5 分钟内不可重复**） |
| `X-Signature` | 见下方算法 |
| `Content-Type` | `application/json` |

**签名算法：**

```
待签字符串 = X-Timestamp + "." + X-Nonce + "." + 原始请求体(raw body bytes)
X-Signature = HEX( HMAC_SHA256(app_secret, 待签字符串) )
```

> ⚠️ 签名用的请求体必须与实际发送的字节**完全一致**（含空格、字段顺序）。建议先序列化出 body 字符串，再用同一份去算签名和发送。GET 请求 body 为空字符串。

**Node.js 示例：**

```js
const crypto = require('crypto');
const body = JSON.stringify(payload);               // 实际发送的就是这个 body
const ts = Math.floor(Date.now() / 1000).toString();
const nonce = crypto.randomBytes(12).toString('hex');
const sig = crypto.createHmac('sha256', APP_SECRET)
  .update(ts + '.' + nonce + '.' + body).digest('hex');

await fetch(BASE_URL + '/api/v1/h5/charge', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-App-Id': APP_ID, 'X-Timestamp': ts, 'X-Nonce': nonce, 'X-Signature': sig,
  },
  body,
});
```

**PHP 示例：**

```php
$body = json_encode($payload, JSON_UNESCAPED_UNICODE);
$ts = (string)time();
$nonce = bin2hex(random_bytes(12));
$sig = hash_hmac('sha256', $ts.'.'.$nonce.'.'.$body, $APP_SECRET);
// 头：X-App-Id, X-Timestamp=$ts, X-Nonce=$nonce, X-Signature=$sig
```

**鉴权失败返回：**

| HTTP | 含义 |
|---|---|
| 401 | 缺少头 / 时间戳过期 / app_id 无效 / 签名错误 |
| 409 | `duplicate request (nonce already used)` —— nonce 重复（重放保护） |
| 429 | `rate limit exceeded` —— 超出频率限制（默认 120 次/分钟/app，请放缓重试） |

---

## 3. 扣款方式

| 方式 | 接口 | 适用 |
|---|---|---|
| **直连扣款** | `POST /api/v1/h5/charge` | 你方自己收集卡号，server-to-server 直接扣款（需承担 PCI 合规） |

> 支持 3DS、成功后向 `notify_url` 推送回调、支持用 `external_order_id` 查单对账。

---

## 4. 接口详情

### 4.1 直连扣款 `POST /api/v1/h5/charge`

**请求体：**

```json
{
  "external_order_id": "ORD20260604203036573555",
  "amount_cents": 1285,
  "currency": "USD",
  "items": [
    { "title": "商品A", "quantity": 1, "unit_amount_cents": 1285 }
  ],
  "card": {
    "card_number": "4111111111111111",
    "cvv": "123",
    "expiry_month": "12",
    "expiry_year": "30",
    "card_holder_name": { "first_name": "John", "last_name": "Doe" },
    "billing_address": {
      "address1": "1 Main St", "city": "New York",
      "state": "NY", "zip_code": "10001", "country": "US"
    }
  },
  "customer": { "email": "user@example.com", "phone": "+1202..." },
  "return_url": "https://你的域名/3ds-return",
  "notify_url": "https://你的域名/notify"
}
```

**字段说明：**

| 字段 | 必填 | 说明 |
|---|---|---|
| `external_order_id` | 是 | 你方订单号，**唯一**，用于幂等与查单 |
| `amount_cents` | 是 | 订单金额（分）。必须等于 `items` 各行 `quantity × unit_amount_cents` 之和 |
| `currency` | 是 | ISO 4217 三字母，如 `USD` |
| `items` | 是 | 商品行，金额合计须等于 `amount_cents` |
| `card.*` | 是 | 卡片信息。`expiry_year` 2 位或 4 位都接受；|
| `customer` | 否 | 邮箱 / 电话 |
| `return_url` | 否 | 3DS 验证完用户回跳地址；不传则用后台配置 |
| `notify_url` | 否 | 异步回调地址；不传则用后台配置 |

**响应：** 直接返回网关结果，关注 `data.result.result_code`：

```json
{ "data": { "result": {
  "result_code": "SUCCEEDED",
  "merchant_order_id": "H5-xxxxxxxx",
  "amount": 1285, "currency": "USD"
} } }
```

`result_code` 取值：`SUCCEEDED`（成功）/ `FAILED`（失败）/ `PENDING`、`PROCESSING`（处理中）/ 各类拒付码。

**需要 3DS 时**，响应会带跳转地址：

```json
{ "data": { "result": {
  "result_code": "PENDING",
  "next_action": { "redirect_url": "https://bank-3ds.example/..." }
} } }
```

→ 你方需把 `redirect_url` 交给**终端用户在浏览器 / WebView 打开**完成验证。这一步无法跳过。验证完成后用户回跳 `return_url`，平台同时会异步对账并向 `notify_url` 推送最终结果。

---

### 4.2 按你方订单号查单 `GET /api/v1/h5/orders/{external_order_id}`

需签名（body 为空）。用于主动对账。响应：

```json
{
  "external_order_id": "ORD...",
  "merchant_order_id": "H5-xxxx",
  "status": "paid",
  "amount_cents": 1285,
  "currency": "USD",
  "payment_status": "SUCCEEDED",
  "result_code": "SUCCEEDED"
}
```

- `status`：会话状态 `open / paid / expired / cancelled`
- `payment_status`：网关订单状态（`SUCCEEDED / FAILED / PENDING …`）

---

## 5. 异步通知（平台 → 你方 `notify_url`）

支付**成功**后，平台向你的 `notify_url` 发送**带签名的 POST**。

**通知请求头**与上文签名规则一致（`X-App-Id` / `X-Timestamp` / `X-Nonce` / `X-Signature`），密钥为你的 `app_secret`。**你方必须按同样算法验签**后再入账。

**通知体：**

```json
{
  "event": "payment.paid",
  "external_order_id": "ORD20260604203036573555",
  "merchant_order_id": "H5-xxxx",
  "status": "paid",
  "amount_cents": 1285,
  "currency": "USD",
  "items": [ ... ],
  "paid_at": "2026-06-04T20:31:05"
}
```

**接收要求：**

- `notify_url` 必须是**公网可达的 HTTPS 地址**；平台出于安全（SSRF 防护）会拒绝指向内网 / 回环 / 保留地址的回调地址。
- 验签通过后，请返回 **HTTP 2xx**。
- 收到非 2xx 或超时，平台会**自动重试**：约 `30s → 2m → 5m → 15m → 30m → 1h → 2h → 6h`，最多 8 次。
- 通知可能**重复送达**，请按 `external_order_id` 做幂等处理（重复通知直接返回 2xx 即可）。
- 兜底：即使通知全部失败，你方仍可用 `4.3 查单接口`主动对账。

--

---

## 7. 幂等规则

- 同一 `external_order_id` 重复调 `/h5/charge`：
  - 金额 / 币种 / 商品不一致 → `409`（拒绝，防止改单）。
  - 已有进行中或成功的扣款 → `409`（返回已有 `merchant_order_id` 与状态，不重复扣款）。
- 建议：每个你方订单只发起一次扣款；需要确认结果时用**查单接口**，不要重复扣。

---

## 8. 错误码速查

| HTTP | 场景 |
|---|---|
| 200 | 请求已处理（业务结果看 `result_code`） |
| 400 | 参数错误（金额/币种/卡号/商品校验失败等，`error` 字段有说明） |
| 401 | 鉴权失败（签名/时间戳/app_id） |
| 409 | nonce 重放 / 订单幂等冲突 |
| 413 | 请求体过大 |
| 429 | 触发限流，请放缓 |
| 500 | 平台内部错误，可稍后重试 |

---

## 9. 对接自检清单

- [ ] `app_secret` 只存在服务端，不下发到客户端
- [ ] 每个请求都重新生成 `X-Timestamp` 与唯一 `X-Nonce`
- [ ] 签名用的 body 与实际发送 body 完全一致
- [ ] `notify_url` 已实现：验签 → 幂等入账 → 返回 2xx
- [ ] 已实现查单兜底对账
- [ ] 3DS：能把 `redirect_url` 交给用户浏览器/WebView 并处理 `return_url` 回跳
