# Payment Checkout Form with Real diandianpay API Integration

## Overview
Complete payment checkout form integrated with diandianpay.com payment gateway. Supports real card payment processing with 3DS verification via official production API.

## Project Structure
- `app.py` - Flask backend that calls real diandianpay production API with RSA signature
- `index.html` - Payment form page
- `script.js` - Form handling and API integration
- `static/` - Static assets (CSS, images)

## Technology Stack
- Backend: Python Flask with PyCryptodome for RSA signing
- Frontend: HTML5, Vanilla JavaScript, CSS3
- Payment Gateway: diandianpay.com Production API (https://api.diandianpay.com)

## API Integration
The backend acts as a proxy to diandianpay production API:
1. Receives payment data from frontend
2. Generates RSA signature using private key
3. Signs: `{merchant_id}.{timestamp}.{timezone}.{request_body}`
4. Adds required headers (signature, timestamp, timezone)
5. Calls https://api.diandianpay.com/api/v1/payment
6. Returns real API response to frontend

## Configuration
**Required environment variables:**
- `DIANDIANPAY_MERCHANT_ID` - Your production merchant ID from diandianpay
- `DIANDIANPAY_PRIVATE_KEY` - Your RSA private key (full PEM format including headers)

**Environment:** PRODUCTION (https://api.diandianpay.com)

## Payment Flow
1. User fills payment form (amount auto-converts to cents: $20 → 2000)
2. Frontend sends payment data with browser/device info
3. Backend signs request and calls real diandianpay API
4. API returns one of:
   - **SUCCEEDED**: Payment completed
   - **FAILED**: Payment failed (shows error message)
   - **PENDING**: Needs 3DS verification (redirects to bank's 3DS page)
5. If 3DS required, user verifies with bank, then returns to success page

## Recent Changes (Oct 13, 2025)
- **✅ 全面升级错误处理系统 (Comprehensive Error Handling System)**
  - **完整的API状态码支持（20+种状态）**：
    - 成功状态：SUCCEEDED
    - 处理中状态：PENDING (区分3DS跳转和普通排队)、THREEDS_REQUIRED
    - 验证错误：VALIDATION_ERROR、INCORRECT_NUMBER、INCORRECT_CVC
    - 卡片问题：UNSUPPORTED_CARD、EXPIRED_CARD、LOST_CARD、STOLEN_CARD
    - 资金问题：INSUFFICIENT_FUNDS
    - 银行拒绝：CARD_DECLINED、GENERIC_DECLINE、DO_NOT_HONOR
    - 限制相关：CARD_VELOCITY_EXCEEDED、RATE_LIMITED、DUPLICATE_REQUEST
    - 系统问题：PROCESSING_ERROR、FRAUD_SUSPECTED
    - 其他：FAILED、CANCELLED、UNKNOWN
  - **智能错误消息转换**：
    - API返回的技术术语自动转换为通俗语言
    - 优先级：API details → result_message → 状态码映射表
    - 所有消息均为用户友好的英文说明
  - **网络层错误处理**：
    - 请求超时检测（30秒）
    - 网络连接错误提示
    - JSON解析失败处理
    - 响应格式完整性验证
  - **HTTP状态码分类**：
    - 5xx服务器错误 → 可重试提示
    - 402支付错误 → 具体错误原因
    - 4xx客户端错误 → 详细验证提示
  - **三种UI状态**：
    - ✓ 成功（绿色）- "Payment Successful"
    - ⏱ 处理中（橙色）- "Payment Processing"  
    - ✗ 失败（红色）- "Payment Failed" + 具体原因
  - **PENDING状态智能处理**：
    - 有redirect URL → 自动跳转3DS验证
    - 无redirect URL → 显示处理中状态（避免误报错误）

- **✅ 修复年份格式问题 (Production Year Format Fix)**
  - **问题原因**：生产环境API要求2位年份（YY），但之前设置为4位（YYYY）
  - **修复内容**：
    - 前端自动转换：输入4位年份（2030）→ 自动截取为2位（30）
    - 后端验证：接受2位年份格式（25-99）
    - 智能兼容：用户可输入2位或4位年份，系统自动处理
  - **测试说明**：可使用2位（30）或4位（2030）年份填写表单

- **✅ 正式切换到生产环境 (PRODUCTION)**
  - 更新 API 端点：https://api.diandianpay.com/api/v1/payment
  - 配置生产凭证：已安全存储在环境变量中
    - `DIANDIANPAY_MERCHANT_ID` - 生产商户ID
    - `DIANDIANPAY_PRIVATE_KEY` - RSA 私钥
  - 部署配置：Gunicorn WSGI 服务器（2 workers，Autoscale 模式）
  - 生产环境自动禁用 Flask debug 模式
  - 所有安全措施已启用：HTTPS 强制、HSTS、输入验证、XSS 防护

## Recent Changes (Oct 12, 2025)
- **✅ Enhanced Order ID Generation & Payment Result Display**
  - Implemented new order ID format: `YYYYMMDDHHMMSS + 4-digit random number` (e.g., 202510121030455678)
  - Order ID length: ~20 characters (well under 64 character limit)
  - Replaced alert dialogs with in-page payment result display in maindiv
  - **Success page shows:**
    - Green checkmark icon
    - "Payment Successful" message
    - Last 4 digits of card number (•••• 1234)
    - Payment amount with currency
    - Order ID
    - "Make Another Payment" button
  - **Failure page shows:**
    - Red X icon
    - "Payment Failed" message
    - Last 4 digits of card number
    - Payment amount with currency
    - Order ID
    - User-friendly error message (no technical jargon)
    - "Try Again" button
  - **Smart Error Handling:**
    - Converts technical API errors to simple, clear English messages
    - **Error code mappings:**
      - `generic_decline` → "General decline"
      - `insufficient_funds` → "Insufficient funds"
      - `lost_card` → "Lost card"
      - `stolen_card` → "Stolen card"
      - `card_velocity_exceeded` → "Expired card"
      - `incorrect_cvc` → "Incorrect CVC"
      - `incorrect_number` → "Incorrect card number"
      - `UNSUPPORTED_CARD` → "American Express cards are not supported"
    - Removes all technical fields (field names, error codes, JSON structures)
    - Clean, professional error display with orange background
  - Uses Fetch API for async payment requests
  - Maintains 3DS redirect functionality for PENDING status

## Previous Changes (Oct 13, 2025)
- **✅ Switched to Production Environment**
  - Changed API endpoint to production: https://api.diandianpay.com
  - All security features maintained (HTTPS enforcement, input validation, XSS protection)
  - Ready for live payment processing

## Previous Changes (Oct 10, 2025)
- **✅ Payment API Integration Complete!**
  - Switched to RSA signature algorithm (from HMAC-SHA256)
  - Installed PyCryptodome for RSA signing
  - Fixed signature generation with `ensure_ascii=False` for Chinese characters
  - Fixed year format (4-digit → 2-digit for expiry_year)
  - Successfully tested payment flow
  - Secured credentials via environment variables (DIANDIANPAY_MERCHANT_ID, DIANDIANPAY_PRIVATE_KEY)
- **Fixed responsive design**:
  - Footer logo now scales properly on mobile devices
  - Added `.footer-img` class with `max-width: 100%` and `height: auto`
- **Previous changes (Oct 3)**:
  - Removed all mock/simulation code
  - Added env field with browser/device information
  - Fixed amount conversion (always converts to minor currency units)
  - Fixed /payment-return page to show real status (SUCCESS/FAILED/PENDING)
  - Supports all status formats (case-insensitive)

## API Endpoints
- `GET /` - Serves payment form
- `GET /<path>` - Serves static files
- `POST /api/v1/payment` - Proxies to diandianpay API with signature
- `GET /payment-return` - 3DS verification return page

## Admin Management System (Nov 11, 2025)
- **后台路径**: `/admin/login` (密码保护，用户不可见)
- **功能特性**:
  - 📊 订单管理：查看所有支付订单（成功/失败/处理中）
  - 🔍 搜索查询：按订单号、状态筛选，分页显示
  - 📈 统计面板：总订单数、成功/失败金额、成功率
  - 🔑 凭证管理：更新商户ID和RSA私钥
  - 📋 审计日志：记录所有凭证更改（SHA-256指纹，不存储原始密钥）
- **安全措施**:
  - Session认证（30分钟超时）
  - HTTPOnly + Secure + SameSite=Strict cookies
  - 敏感数据脱敏（仅存储卡号后4位）
  - 私钥哈希化（SHA-256指纹）
  - 密码保护（需设置ADMIN_PASSWORD环境变量）
- **数据库**: SQLite（开发）/ PostgreSQL（生产可选）
- **自动记录**: 所有支付请求自动记录到数据库

## Development
- **Development:** Runs on port 5000 with Flask dev server
- **Production (Autoscale):** Uses Gunicorn WSGI server with 2 workers, bound to 0.0.0.0:5000
- Before testing, set environment variables:
  - `DIANDIANPAY_MERCHANT_ID` - 商户ID
  - `DIANDIANPAY_PRIVATE_KEY` - RSA私钥
  - `ADMIN_PASSWORD` - 后台管理密码（强密码）

## Security Measures (Oct 12, 2025)
### 🔒 Data Encryption & Transmission
- **HTTPS Enforcement**: Production environment requires HTTPS for all requests
- **HSTS Headers**: Strict-Transport-Security forces browsers to use HTTPS only
- **Secure API Communication**: All payment data transmitted to diandianpay via HTTPS

### 🛡️ Input Validation & Sanitization
- **Server-Side Validation**:
  - Card number: 13-19 digits, numeric only
  - CVV: 3-4 digits
  - Expiry month: 01-12
  - Expiry year: Valid 2-digit year (>= 25)
  - Amount: Positive integer with maximum limit
- **Text Sanitization**: All user inputs (names, addresses, emails) are HTML-escaped and length-limited
- **Blocked Paths**: Automatic rejection of requests to sensitive files (.env, .git, config files)

### 🚫 XSS Attack Prevention
- **HTML Escaping**: All dynamic content is escaped before rendering in both backend and frontend
- **CSP Headers**: Content Security Policy prevents unauthorized script execution
- **Frontend Escaping**: Custom `escapeHtml()` function protects against malicious input in payment results

### 📝 Secure Logging
- **No Sensitive Data**: Card numbers, CVV, signatures, and private keys are NEVER logged
- **Server Logs**: Only log order IDs and payment status codes
- **Client Logs**: Only log order IDs and result codes (no payment details)

### 🔐 Security Headers
- **HSTS**: Strict-Transport-Security with 1-year max-age
- **CSP**: Content-Security-Policy restricts resource loading
- **X-Frame-Options**: DENY to prevent clickjacking
- **X-Content-Type-Options**: nosniff to prevent MIME-type attacks
- **X-XSS-Protection**: Browser XSS filter enabled

### ⚙️ Production Safeguards
- **Debug Mode Disabled**: Flask debug mode automatically disabled in production
- **Cache Control**: Payment API responses use no-cache headers
- **Error Handling**: Internal errors don't expose sensitive details to clients

## User Preferences
- Language: Chinese and English support
- No mock data - only real API integration
