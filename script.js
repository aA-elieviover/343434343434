// HTML 转义函数 - 防止 XSS 攻击
function escapeHtml(text) {
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return String(text).replace(/[&<>"']/g, m => map[m]);
}

// 外部平台（店匠）跳转收银台带过来的参数：金额/币种/订单号/付款后回跳地址
const EXTERNAL_CHECKOUT = (function readExternalCheckoutParams() {
    try {
        const p = new URLSearchParams(window.location.search);
        const amount = (p.get('amount') || '').trim();
        const currency = (p.get('currency') || '').trim().toUpperCase();
        const orderId = (p.get('order') || '').trim().slice(0, 128);
        const h5Session = (p.get('h5_session') || '').trim().slice(0, 100);
        let returnUrl = (p.get('return_url') || '').trim();
        // 只允许 http/https 回跳地址，防止 javascript: 等注入
        if (returnUrl && !/^https?:\/\//i.test(returnUrl)) {
            returnUrl = '';
        }
        const validAmount = /^[0-9]+(\.[0-9]{1,2})?$/.test(amount) ? amount : '';
        const validCurrency = /^[A-Z]{3}$/.test(currency) ? currency : '';
        return {
            amount: validAmount,
            currency: validCurrency,
            orderId: orderId,
            h5Session: h5Session,
            returnUrl: returnUrl,
            active: !!(validAmount && orderId)
        };
    } catch (e) {
        return { amount: '', currency: '', orderId: '', h5Session: '', returnUrl: '', active: false };
    }
})();

// 生成订单号函数
function generateOrderId() {
    const now = new Date();
    const year = now.getUTCFullYear();
    const month = String(now.getUTCMonth() + 1).padStart(2, '0');
    const day = String(now.getUTCDate()).padStart(2, '0');
    const hours = String(now.getUTCHours()).padStart(2, '0');
    const minutes = String(now.getUTCMinutes()).padStart(2, '0');
    const seconds = String(now.getUTCSeconds()).padStart(2, '0');
    const timestamp = `${year}${month}${day}${hours}${minutes}${seconds}`;
    const randomNumber = Math.floor(1000 + Math.random() * 9000);
    return `${timestamp}${randomNumber}`;
}

// API状态码映射表 - 所有可能的支付状态及对应的用户友好提示
const STATUS_MESSAGES = {
    // 成功状态
    'SUCCEEDED': { message: 'Payment successful!', type: 'success', retryable: false },
    
    // 需要额外验证
    'PENDING': { message: 'Payment verification required.', type: 'pending', retryable: false },
    'THREEDS_REQUIRED': { message: 'Additional verification required. Redirecting...', type: 'pending', retryable: false },
    
    // 验证错误（可修正）
    'VALIDATION_ERROR': { message: 'Please check your card information and try again.', type: 'retryable', retryable: true },
    
    // 卡片问题（不可重试）
    'UNSUPPORTED_CARD': { message: 'This card type is not supported. Please use a different card.', type: 'hard_failure', retryable: false },
    'EXPIRED_CARD': { message: 'Your card has expired. Please use a different card.', type: 'hard_failure', retryable: false },
    'LOST_CARD': { message: 'This card has been reported as lost. Please use a different card.', type: 'hard_failure', retryable: false },
    'STOLEN_CARD': { message: 'This card has been reported as stolen. Please use a different card.', type: 'hard_failure', retryable: false },
    'INCORRECT_NUMBER': { message: 'The card number is incorrect. Please check and try again.', type: 'retryable', retryable: true },
    'INCORRECT_CVC': { message: 'The security code (CVV) is incorrect. Please check and try again.', type: 'retryable', retryable: true },
    
    // 资金问题（可重试）
    'INSUFFICIENT_FUNDS': { message: 'Insufficient funds. Please use a different card or add funds to your account.', type: 'retryable', retryable: true },
    
    // 银行拒绝（可重试）
    'CARD_DECLINED': { message: 'Your card was declined. Please try a different card.', type: 'retryable', retryable: true },
    'GENERIC_DECLINE': { message: 'Your card was declined. Please contact your bank or try a different card.', type: 'retryable', retryable: true },
    'DO_NOT_HONOR': { message: 'Payment declined by your bank. Please contact your bank for details.', type: 'hard_failure', retryable: false },
    
    // 限制相关（可重试）
    'CARD_VELOCITY_EXCEEDED': { message: 'Transaction limit exceeded. Please wait a moment and try again.', type: 'retryable', retryable: true },
    'RATE_LIMITED': { message: 'Too many requests. Please wait a moment and try again.', type: 'retryable', retryable: true },
    'DUPLICATE_REQUEST': { message: 'This payment has already been processed.', type: 'hard_failure', retryable: false },
    
    // 系统问题（可重试）
    'PROCESSING_ERROR': { message: 'Payment processing error. Please try again.', type: 'retryable', retryable: true },
    'FRAUD_SUSPECTED': { message: 'Payment flagged for security review. Please contact support.', type: 'hard_failure', retryable: false },
    
    // 其他
    'FAILED': { message: 'Payment failed. Please try again.', type: 'retryable', retryable: true },
    'CANCELLED': { message: 'Payment was cancelled.', type: 'hard_failure', retryable: false },
    'UNKNOWN': { message: 'An unexpected error occurred. Please try again.', type: 'retryable', retryable: true }
};

// 将技术性错误转换为用户友好的消息
function getUserFriendlyError(errorData) {
    console.log('Converting error to user-friendly message:', errorData);
    
    // 如果是简单字符串，直接返回（已经是用户友好的消息）
    if (typeof errorData === 'string') {
        return cleanErrorMessage(errorData);
    }
    
    // 尝试解析 JSON 格式的错误
    try {
        let errorObj = errorData;
        
        // 如果是嵌套的 message 字段，尝试解析
        if (errorData.message && typeof errorData.message === 'string') {
            try {
                errorObj = JSON.parse(errorData.message);
            } catch {
                errorObj = errorData;
            }
        }
        
        // 检查 API 返回的错误结构
        if (errorObj.result) {
            const result = errorObj.result;
            const resultCode = result.result_code || '';
            
            // 优先显示 details 中的具体错误消息（API返回的原因）
            if (result.details && result.details.length > 0) {
                const messages = result.details.map(detail => {
                    return cleanErrorMessage(detail.message || '');
                }).filter(msg => msg);
                
                if (messages.length > 0) {
                    return messages.join('; ');
                }
            }
            
            // 其次显示 result_message（API返回的错误描述）
            if (result.result_message) {
                const cleanedMessage = cleanErrorMessage(result.result_message);
                // 如果清理后的消息有意义，返回它；否则使用状态码映射
                if (cleanedMessage && cleanedMessage.length > 10) {
                    return cleanedMessage;
                }
            }
            
            // 最后根据 result_code 从映射表返回友好消息
            if (STATUS_MESSAGES[resultCode]) {
                return STATUS_MESSAGES[resultCode].message;
            }
            
            // 未知状态码，返回通用消息
            return STATUS_MESSAGES['UNKNOWN'].message;
        }
        
        // 检查是否有 error 字段
        if (errorObj.error) {
            return cleanErrorMessage(errorObj.error);
        }
    } catch (e) {
        console.error('Error parsing error message:', e);
    }
    
    // 默认友好消息
    return 'Payment failed. Please check your card details and try again.';
}

// 清理错误消息：去除技术术语，保持自然语言
function cleanErrorMessage(message) {
    if (!message) return '';
    
    // 将常见技术术语替换为通俗语言
    let cleaned = String(message)
        .replace(/String should have at most (\d+) characters?/gi, 'Input is too long (maximum $1 characters)')
        .replace(/String should have at least (\d+) characters?/gi, 'Input is too short (minimum $1 characters)')
        .replace(/Field required/gi, 'Required field is missing')
        .replace(/Invalid format/gi, 'Format is incorrect')
        .replace(/generic_decline/gi, 'Card was declined')
        .replace(/insufficient_funds/gi, 'Insufficient funds')
        .replace(/lost_card/gi, 'Card reported as lost')
        .replace(/stolen_card/gi, 'Card reported as stolen')
        .replace(/card_velocity_exceeded/gi, 'Card transaction limit exceeded')
        .replace(/incorrect_cvc/gi, 'Incorrect security code (CVV)')
        .replace(/incorrect_number/gi, 'Incorrect card number')
        .replace(/expired_card/gi, 'Card has expired')
        .replace(/expiry_month/gi, 'expiration month')
        .replace(/expiry_year/gi, 'expiration year')
        .replace(/card_number/gi, 'card number')
        .replace(/cvv/gi, 'security code')
        .replace(/VALIDATION_ERROR/gi, 'validation error')
        .replace(/-&gt;/g, '→')  // 替换HTML编码的箭头
        .replace(/order → payment_method → payment_data → /gi, '')  // 移除字段路径前缀
        .trim();
    
    // 首字母大写（如果还没有的话）
    if (cleaned && cleaned[0] === cleaned[0].toLowerCase()) {
        cleaned = cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
    }
    
    // 确保以句号结尾（如果还没有标点符号）
    if (cleaned && !cleaned.match(/[.!?]$/)) {
        cleaned += '.';
    }
    
    return cleaned;
}

// JavaScript to handle form submission and toggling fields
// ============ 有效期输入框：自动格式化 + 兼容多种格式 ============
// 支持输入：08/29、0829、05/2029、052029、8/29、8/2029 等
// 自动转换为 MM/YY 显示，并填到隐藏的 expiry_month / expiry_year
(function setupExpiryDateField() {
    const input = document.getElementById('expiry_date');
    if (!input) return;
    const hiddenMonth = document.getElementById('expiry_month');
    const hiddenYear = document.getElementById('expiry_year');

    function syncHidden(month, year) {
        hiddenMonth.value = month || '';
        hiddenYear.value = year || '';
    }

    function formatOnInput(e) {
        // 只保留数字
        let digits = e.target.value.replace(/\D/g, '');
        if (digits.length > 6) digits = digits.slice(0, 6); // 最多 MMYYYY
        let display = digits;
        if (digits.length >= 3) {
            // 自动插入 /
            display = digits.slice(0, 2) + '/' + digits.slice(2);
        }
        e.target.value = display;
    }

    function parseExpiry(value) {
        // 提取所有数字
        const digits = value.replace(/\D/g, '');
        let month = '', year = '';
        if (digits.length === 3) {
            // MYY → 0M/YY
            month = '0' + digits[0];
            year = digits.slice(1);
        } else if (digits.length === 4) {
            // MMYY
            month = digits.slice(0, 2);
            year = digits.slice(2);
        } else if (digits.length === 5) {
            // MYYYY → 0M/YYYY
            month = '0' + digits[0];
            year = digits.slice(3); // 取年的后两位
        } else if (digits.length === 6) {
            // MMYYYY
            month = digits.slice(0, 2);
            year = digits.slice(4); // 取年的后两位
        } else if (digits.length === 2) {
            // 用户只填了月份，无效
            month = digits;
        }
        return { month, year };
    }

    input.addEventListener('input', function(e) {
        formatOnInput(e);
        const { month, year } = parseExpiry(e.target.value);
        syncHidden(month, year);
    });

    input.addEventListener('blur', function(e) {
        // 失焦时，把内容规范化显示为 MM/YY
        const { month, year } = parseExpiry(e.target.value);
        if (month && year) {
            e.target.value = `${month}/${year}`;
            syncHidden(month, year);
        }
    });
})();

document.getElementById("payment-btn").addEventListener("click", function() {
    // Hide the unnecessary elements when the button is clicked
    document.querySelector(".amounttext").style.display = "none";
    document.querySelector(".inputcurr").style.display = "none";
    document.querySelector(".inputform").style.display = "none";
    document.querySelector(".inputsubmits").style.display = "none";
    document.getElementById("payment-fields").style.display = "block";
});

// 店匠跳转过来时：自动填好金额/币种并锁定，直接进入填卡步骤，顾客不用手输金额
(function applyExternalCheckout() {
    if (!EXTERNAL_CHECKOUT.active) return;

    const amountInput = document.getElementById("amount");
    if (amountInput) {
        amountInput.value = EXTERNAL_CHECKOUT.amount;
        amountInput.readOnly = true;
    }
    if (EXTERNAL_CHECKOUT.currency) {
        const currencySelect = document.getElementById("input-currency");
        if (currencySelect) {
            const hasOption = Array.from(currencySelect.options).some(o => o.value === EXTERNAL_CHECKOUT.currency);
            if (hasOption) currencySelect.value = EXTERNAL_CHECKOUT.currency;
        }
    }

    // 直接跳到填卡步骤，省去"输入金额 → 继续"这一步
    const amountText = document.querySelector(".amounttext");
    const inputCurr = document.querySelector(".inputcurr");
    const inputForm = document.querySelector(".inputform");
    const inputSubmits = document.querySelector(".inputsubmits");
    if (amountText) amountText.style.display = "none";
    if (inputCurr) inputCurr.style.display = "none";
    if (inputForm) inputForm.style.display = "none";
    if (inputSubmits) inputSubmits.style.display = "none";
    const fields = document.getElementById("payment-fields");
    if (fields) fields.style.display = "block";
})();

document.getElementById("payment-form").addEventListener("submit", async function(event) {
    event.preventDefault();

    const formData = new FormData(document.getElementById("payment-form"));
    
    // 获取表单中的姓名
    const fullName = formData.get("order.shipping.shipping_name.full_name");
    const nameParts = fullName.split(' ');
    const firstName = nameParts[0] || fullName;
    const lastName = nameParts.slice(1).join(' ') || fullName;

    // 外部 H5/App 支付链接由服务端锁定订单号；普通支付页本地生成订单号。
    const orderId = EXTERNAL_CHECKOUT.active && EXTERNAL_CHECKOUT.h5Session
        ? EXTERNAL_CHECKOUT.orderId
        : generateOrderId();
    
    // 获取卡号并清理（移除空格、横杠等非数字字符）
    const rawCardNumber = formData.get("order.payment_method.payment_data.card_number");
    const cardNumber = rawCardNumber.replace(/[\s\-]/g, ''); // 移除空格和横杠
    const lastFourDigits = cardNumber.slice(-4);
    const paymentAmount = formData.get("order.payment_amount.value");
    const currency = formData.get("order.payment_amount.currency");

    // 处理年份：如果输入4位年份（如2030），转换为2位（30）
    let expiryYear = formData.get("order.payment_method.payment_data.expiry_year");
    if (expiryYear && expiryYear.length === 4) {
        expiryYear = expiryYear.slice(-2); // 取后两位
    }

    const paymentData = {
        order: {
            merchant_order_id: orderId,
            payment_amount: {
                currency: formData.get("order.payment_amount.currency"),
                value: Math.round(formData.get("order.payment_amount.value") * 100)
            },
            payment_method: {
                payment_type: "CARD",
                payment_data: {
                    card_number: cardNumber, // 使用清理后的卡号（已移除空格和横杠）
                    expiry_month: formData.get("order.payment_method.payment_data.expiry_month"),
                    expiry_year: expiryYear, // 使用2位年份（YY格式）用于生产环境
                    cvv: formData.get("order.payment_method.payment_data.cvv"),
                    country: "US",
                    requires_3ds: false,
                    card_holder_name: {
                        first_name: firstName,
                        last_name: lastName,
                        full_name: fullName
                    },
                    billing_address: {
                        address1: formData.get("order.shipping.shipping_address.address1"),
                        city: "Unknown",
                        state: "Unknown",
                        country: "US",
                        zip_code: "00000"
                    }
                }
            },
            shipping: {
                shipping_name: {
                    first_name: firstName,
                    last_name: lastName,
                    full_name: fullName
                },
                shipping_address: {
                    address1: formData.get("order.shipping.shipping_address.address1"),
                    city: "Unknown",
                    state: "Unknown",
                    country: "US",
                    zip_code: "00000"
                },
                email: formData.get("order.shipping.email"),
                phone: formData.get("order.shipping.phone")
            }
        },
        env: {
            terminal_type: "WEB",
            browser_info: {
                user_agent: navigator.userAgent,
                accept_header: "text/html,application/json",
                java_enabled: false,
                java_script_enabled: true,
                language: navigator.language || "en-US"
            },
            client_ip: "",
            device_info: {
                time_zone_offset: new Date().getTimezoneOffset(),
                device_language: navigator.language || "en-US",
                screen_width: window.screen.width,
                screen_height: window.screen.height
            }
        },
        redirect_url: window.location.origin + "/payment-return"
    };

    // 分部归属：从 URL 路径 /b/<slug>/ 或 cookie 提取 branch_slug
    const pathMatch = window.location.pathname.match(/^\/b\/([a-z0-9-]{1,40})\b/);
    const cookieMatch = document.cookie.match(/(?:^|;\s*)branch_slug=([a-z0-9-]{1,40})/);
    const branchSlug = (pathMatch && pathMatch[1]) || (cookieMatch && cookieMatch[1]) || '';
    if (branchSlug) {
        paymentData.branch_slug = branchSlug;
    }

    // 店匠/H5 跳转收银台：把外部订单号一起带给后端，方便后台对账
    if (EXTERNAL_CHECKOUT.active && EXTERNAL_CHECKOUT.orderId) {
        paymentData.external_order_id = EXTERNAL_CHECKOUT.orderId;
        paymentData.external_source = EXTERNAL_CHECKOUT.h5Session ? 'h5_app' : 'shoplazza';
    }
    if (EXTERNAL_CHECKOUT.active && EXTERNAL_CHECKOUT.h5Session) {
        paymentData.h5_session_id = EXTERNAL_CHECKOUT.h5Session;
    }

    // 安全日志 - 仅记录订单ID，不记录卡号和CVV等敏感信息
    console.log('Submitting payment for order:', orderId);

    try {
        // 设置请求超时（30秒）
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 30000);
        
        const response = await fetch('/api/v1/payment', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(paymentData),
            signal: controller.signal
        });
        
        clearTimeout(timeoutId);

        // 尝试解析JSON响应
        let result;
        try {
            result = await response.json();
        } catch (parseError) {
            console.error('JSON parse error:', parseError);
            showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, 
                'Server response error. Please try again or contact support.');
            return;
        }
        
        // 安全日志 - 仅记录支付状态，不记录敏感数据
        console.log('Payment status:', result?.data?.result?.result_code || result?.error?.code || 'unknown');
        
        // 优先处理错误响应（后端转发的API错误 或 网络层错误）
        if (!response.ok || (result && result.error) || !result || !result.data || !result.data.result) {
            console.error('Error response:', { status: response.status, result });
            
            // 尝试从多种可能的错误结构中提取友好错误消息
            let friendlyError;
            if (result && result.error) {
                // 后端返回 {error: {code, message}} 结构
                const errCode = result.error.code;
                const errMsg = result.error.message;
                friendlyError = getUserFriendlyError({ result_code: errCode, result_message: errMsg });
            } else if (result && result.data) {
                // 部分API响应：有data但无result
                friendlyError = getUserFriendlyError(result.data);
            } else if (response.status >= 500) {
                friendlyError = 'Server error occurred. Please try again in a moment.';
            } else if (response.status >= 400) {
                friendlyError = 'Payment request was rejected. Please verify your card details and try again.';
            } else {
                friendlyError = 'Unable to process payment. Please try again or contact support.';
            }
            
            showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, friendlyError);
            return;
        }
        
        const resultCode = result.data.result.result_code;
        const statusInfo = STATUS_MESSAGES[resultCode] || STATUS_MESSAGES['UNKNOWN'];
        
        // 根据result_code分类处理（此处response.ok一定为true且data.result存在）
        if (response.ok) {
            if (resultCode === 'SUCCEEDED') {
                // 支付成功 - 显示成功页面
                showPaymentResult('success', lastFourDigits, paymentAmount, currency, orderId);
            } else if (resultCode === 'PENDING') {
                // PENDING状态：检查是否需要3DS验证
                if (result.data.next_action && result.data.next_action.redirect_url) {
                    console.log('Redirecting to 3DS verification');
                    window.location.href = result.data.next_action.redirect_url;
                } else {
                    // 支付在处理中，无需额外操作
                    showPaymentResult('pending', lastFourDigits, paymentAmount, currency, orderId, 
                        'Payment is being processed. Please wait a moment or contact support if the issue persists.');
                }
            } else if (resultCode === 'THREEDS_REQUIRED') {
                // 明确需要3DS验证
                if (result.data.next_action && result.data.next_action.redirect_url) {
                    console.log('Redirecting to 3DS verification');
                    window.location.href = result.data.next_action.redirect_url;
                } else {
                    showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, 
                        'Payment verification required but redirect link is missing. Please contact support.');
                }
            } else {
                // 处理所有失败情况
                const friendlyError = getUserFriendlyError(result.data);
                showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, friendlyError);
            }
        } else {
            // HTTP错误状态（400, 422, 500等）
            if (response.status >= 500) {
                // 服务器错误 - 可重试
                showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, 
                    'Server error occurred. Please try again in a moment.');
            } else if (response.status === 402) {
                // 支付必需错误
                const friendlyError = getUserFriendlyError(result.data || result);
                showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, friendlyError);
            } else {
                // 客户端错误（400, 422等）
                const friendlyError = getUserFriendlyError(result.data || result.error || result);
                showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, friendlyError);
            }
        }
    } catch (error) {
        console.error('Payment error:', error);
        
        // 区分不同类型的网络错误
        if (error.name === 'AbortError') {
            // 请求超时
            showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, 
                'Request timeout. Please check your internet connection and try again.');
        } else if (error.message.includes('Failed to fetch') || error.message.includes('NetworkError')) {
            // 网络连接问题
            showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, 
                'Network connection error. Please check your internet connection and try again.');
        } else {
            // 其他未知错误
            showPaymentResult('failed', lastFourDigits, paymentAmount, currency, orderId, 
                'Unable to process payment. Please try again or contact support.');
        }
    }
});

// 显示支付结果函数（安全版本 - 所有用户输入已转义）
function showPaymentResult(status, lastFourDigits, amount, currency, orderId, errorMessage = '') {
    const maindiv = document.querySelector('.maindiv');
    
    // 转义所有动态内容，防止 XSS
    const safeLastFour = escapeHtml(lastFourDigits);
    const safeAmount = escapeHtml(amount);
    const safeCurrency = escapeHtml(currency);
    const safeOrderId = escapeHtml(orderId);
    const safeErrorMessage = escapeHtml(errorMessage);
    
    let resultHTML = '';
    
    if (status === 'success') {
        // 支付成功页面
        resultHTML = `
            <div style="text-align: center; padding: 40px 20px;">
                <div style="margin-bottom: 30px;">
                    <div style="width: 80px; height: 80px; background: #4CAF50; border-radius: 50%; margin: 0 auto; display: flex; align-items: center; justify-content: center;">
                        <span style="color: white; font-size: 50px;">✓</span>
                    </div>
                </div>
                
                <h1 style="color: #4CAF50; margin-bottom: 30px;">Payment Successful</h1>
                
                <div style="background: #f5f5f5; padding: 20px; border-radius: 8px; margin: 20px auto; max-width: 400px; text-align: left;">
                    <div style="margin-bottom: 15px;">
                        <strong>Card Number:</strong> •••• ${safeLastFour}
                    </div>
                    <div style="margin-bottom: 15px;">
                        <strong>Amount:</strong> ${safeCurrency} ${safeAmount}
                    </div>
                    <div>
                        <strong>Order ID:</strong> ${safeOrderId}
                    </div>
                </div>
                
                ${EXTERNAL_CHECKOUT.returnUrl ? `
                <a href="${escapeHtml(EXTERNAL_CHECKOUT.returnUrl)}" style="display: inline-block; background: #4CAF50; color: white; text-decoration: none; padding: 12px 40px; border-radius: 5px; font-size: 16px; cursor: pointer; margin-top: 20px;">
                    Return to Store
                </a>
                ` : `
                <button onclick="location.reload()" style="background: #4CAF50; color: white; border: none; padding: 12px 40px; border-radius: 5px; font-size: 16px; cursor: pointer; margin-top: 20px;">
                    Make Another Payment
                </button>
                `}
            </div>
        `;
    } else if (status === 'pending') {
        // 支付处理中页面
        resultHTML = `
            <div style="text-align: center; padding: 40px 20px;">
                <div style="margin-bottom: 30px;">
                    <div style="width: 80px; height: 80px; background: #FF9800; border-radius: 50%; margin: 0 auto; display: flex; align-items: center; justify-content: center;">
                        <span style="color: white; font-size: 50px;">⏱</span>
                    </div>
                </div>
                
                <h1 style="color: #FF9800; margin-bottom: 30px;">Payment Processing</h1>
                
                <div style="background: #f5f5f5; padding: 20px; border-radius: 8px; margin: 20px auto; max-width: 400px; text-align: left;">
                    <div style="margin-bottom: 15px;">
                        <strong>Card Number:</strong> •••• ${safeLastFour}
                    </div>
                    <div style="margin-bottom: 15px;">
                        <strong>Amount:</strong> ${safeCurrency} ${safeAmount}
                    </div>
                    <div style="margin-bottom: 15px;">
                        <strong>Order ID:</strong> ${safeOrderId}
                    </div>
                    ${safeErrorMessage ? `
                    <div style="margin-top: 20px; padding: 20px; background: #fff3e0; border-radius: 8px; text-align: center;">
                        <div style="color: #e65100; font-size: 16px; line-height: 1.6;">${safeErrorMessage}</div>
                    </div>
                    ` : ''}
                </div>
                
                <button onclick="location.reload()" style="background: #FF9800; color: white; border: none; padding: 12px 40px; border-radius: 5px; font-size: 16px; cursor: pointer; margin-top: 20px;">
                    Check Status
                </button>
            </div>
        `;
    } else {
        // 支付失败页面
        resultHTML = `
            <div style="text-align: center; padding: 40px 20px;">
                <div style="margin-bottom: 30px;">
                    <div style="width: 80px; height: 80px; background: #f44336; border-radius: 50%; margin: 0 auto; display: flex; align-items: center; justify-content: center;">
                        <span style="color: white; font-size: 50px;">✗</span>
                    </div>
                </div>
                
                <h1 style="color: #f44336; margin-bottom: 30px;">Payment Failed</h1>
                
                <div style="background: #f5f5f5; padding: 20px; border-radius: 8px; margin: 20px auto; max-width: 400px; text-align: left;">
                    <div style="margin-bottom: 15px;">
                        <strong>Card Number:</strong> •••• ${safeLastFour}
                    </div>
                    <div style="margin-bottom: 15px;">
                        <strong>Amount:</strong> ${safeCurrency} ${safeAmount}
                    </div>
                    <div style="margin-bottom: 15px;">
                        <strong>Order ID:</strong> ${safeOrderId}
                    </div>
                    ${safeErrorMessage ? `
                    <div style="margin-top: 20px; padding: 20px; background: #fff3e0; border-radius: 8px; text-align: center;">
                        <div style="color: #e65100; font-size: 16px; line-height: 1.6;">${safeErrorMessage}</div>
                    </div>
                    ` : ''}
                </div>
                
                <button onclick="location.reload()" style="background: #f44336; color: white; border: none; padding: 12px 40px; border-radius: 5px; font-size: 16px; cursor: pointer; margin-top: 20px;">
                    Try Again
                </button>
            </div>
        `;
    }
    
    // 更新 maindiv 内容
    maindiv.innerHTML = resultHTML;
}
