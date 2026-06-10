"""Payment provider registry.

This module keeps the checkout flows independent from any single acquirer.
New providers should implement the same small interface and register a code.
"""
import base64
import json
import time
from decimal import Decimal, ROUND_HALF_UP
from dataclasses import dataclass

import requests
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


DEFAULT_PAYMENT_PROVIDER_CODE = 'diandianpay'
DIANDIANPAY_API_URL = 'https://api.diandianpay.com/api/v1/payment'
HITOPPAY_API_URL = 'https://hitoppaygatewayv2.com/api/client/submit'


class PaymentProviderError(ValueError):
    """Raised when provider configuration or routing is invalid."""


@dataclass(frozen=True)
class PaymentProviderCredentials:
    merchant_id: str = ''
    merchant_secret: str = ''
    private_key: str = ''
    platform_public_key: str = ''
    username: str = ''
    mdkey: str = ''
    api_base_url: str = ''

    @classmethod
    def from_dict(cls, data):
        data = data or {}
        return cls(
            merchant_id=data.get('merchant_id', '') or '',
            merchant_secret=data.get('merchant_secret', '') or '',
            private_key=data.get('private_key', '') or '',
            platform_public_key=data.get('platform_public_key', '') or '',
            username=data.get('username', '') or data.get('merchant_id', '') or '',
            mdkey=data.get('mdkey', '') or data.get('merchant_secret', '') or '',
            api_base_url=data.get('api_base_url', '') or '',
        )


class PaymentProvider:
    code = ''
    name = ''
    credential_fields = ()

    def validate_credentials(self, credentials: PaymentProviderCredentials):
        raise NotImplementedError

    def charge(self, payload: dict, credentials: PaymentProviderCredentials, context: dict | None = None) -> dict:
        raise NotImplementedError


def generate_diandianpay_signature(merchant_id, timestamp, timezone, request_body_str, private_key_str):
    """Generate the RSA signature expected by DiandianPay."""
    if not private_key_str:
        raise ValueError("Private key not configured")

    data_to_sign = f"{merchant_id}.{timestamp}.{timezone}.{request_body_str}"
    private_key_formatted = private_key_str

    if '\\n' in private_key_formatted:
        private_key_formatted = private_key_formatted.replace('\\n', '\n')

    if '\n' not in private_key_formatted:
        if '-----BEGIN RSA PRIVATE KEY-----' in private_key_formatted:
            header = '-----BEGIN RSA PRIVATE KEY-----'
            footer = '-----END RSA PRIVATE KEY-----'
        elif '-----BEGIN PRIVATE KEY-----' in private_key_formatted:
            header = '-----BEGIN PRIVATE KEY-----'
            footer = '-----END PRIVATE KEY-----'
        else:
            raise ValueError("Unsupported private key format")

        body = private_key_formatted.replace(header, '').replace(footer, '').replace(' ', '')
        lines = [header]
        for i in range(0, len(body), 64):
            lines.append(body[i:i + 64])
        lines.append(footer)
        private_key_formatted = '\n'.join(lines)

    private_key = RSA.import_key(private_key_formatted)
    data_hash = SHA256.new(data_to_sign.encode())
    signature = pkcs1_15.new(private_key).sign(data_hash)
    return base64.b64encode(signature).decode('utf-8')


class DiandianPayProvider(PaymentProvider):
    code = 'diandianpay'
    name = 'DiandianPay'
    credential_fields = (
        {
            'name': 'merchant_id',
            'label': '商户ID',
            'type': 'text',
            'required': True,
            'placeholder': 'acct_xxxxxxxxxxxxx',
        },
        {
            'name': 'merchant_secret',
            'label': '商户密钥',
            'type': 'text',
            'required': False,
            'placeholder': '可选，按四方要求填写',
        },
        {
            'name': 'private_key',
            'label': '商户 RSA 私钥',
            'type': 'textarea',
            'required': True,
            'placeholder': '支持 PEM 格式或纯 base64',
        },
        {
            'name': 'platform_public_key',
            'label': '平台公钥',
            'type': 'textarea',
            'required': False,
            'placeholder': '可选，按四方要求填写',
        },
    )

    def validate_credentials(self, credentials: PaymentProviderCredentials):
        if not credentials.merchant_id or not credentials.private_key:
            raise PaymentProviderError('Missing payment gateway credentials')

    def charge(self, payload: dict, credentials: PaymentProviderCredentials, context: dict | None = None) -> dict:
        self.validate_credentials(credentials)

        payload = dict(payload or {})
        payload['merchant_id'] = credentials.merchant_id
        payload_json = json.dumps(payload, separators=(',', ':'), ensure_ascii=False)

        timestamp = str(int(time.time() * 1000))
        timezone = 'Asia/Shanghai'
        signature = generate_diandianpay_signature(
            credentials.merchant_id,
            timestamp,
            timezone,
            payload_json,
            credentials.private_key,
        )

        headers = {
            'Content-Type': 'application/json; charset=UTF-8',
            'signature': signature,
            'timestamp': timestamp,
            'timezone': timezone,
        }

        print(f"Payment API Request - Provider: {self.code}, Order: {payload.get('order', {}).get('merchant_order_id', 'N/A')}")

        try:
            response = requests.post(
                DIANDIANPAY_API_URL,
                data=payload_json.encode('utf-8'),
                headers=headers,
                timeout=30,
            )
            print(f"API Response - Provider: {self.code}, Status: {response.status_code}")

            if response.status_code == 200:
                return response.json()

            try:
                error_data = response.json()
                print(f"API Error Response: {json.dumps(error_data, indent=2, ensure_ascii=False)}")
                return error_data
            except Exception as exc:
                print(f"Failed to parse error response: {exc}")
                return {
                    'error': {
                        'code': response.status_code,
                        'message': 'Payment processing failed',
                    }
                }
        except requests.exceptions.RequestException as exc:
            print(f"API Connection Error: {type(exc).__name__}")
            return {
                'error': {
                    'code': 'REQUEST_FAILED',
                    'message': 'Failed to connect to payment gateway',
                }
            }


def _amount_cents_to_decimal_string(value) -> str:
    cents = Decimal(int(value or 0))
    amount = (cents / Decimal(100)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    return format(amount, 'f')


def _first_nonempty(*values, default=''):
    for value in values:
        if value is not None and str(value).strip():
            return str(value).strip()
    return default


def _split_name(full_name: str) -> tuple[str, str]:
    parts = (full_name or '').strip().split()
    if not parts:
        return 'Customer', 'Customer'
    if len(parts) == 1:
        return parts[0], parts[0]
    return parts[0], ' '.join(parts[1:])


def _hitoppay_products(context: dict | None, order: dict) -> str:
    context = context or {}
    raw_items = context.get('items') if isinstance(context.get('items'), list) else []
    products = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            continue
        qty = int(item.get('qty') or item.get('quantity') or 1)
        line_cents = int(item.get('line_cents') or item.get('line_amount_cents') or item.get('total_cents') or 0)
        unit_cents = int(item.get('price_cents') or item.get('unit_amount_cents') or (round(line_cents / max(qty, 1)) if line_cents else 0))
        products.append({
            'product_sku': _first_nonempty(item.get('sku'), item.get('variant_id'), item.get('product_id'), f'item-{idx + 1}'),
            'product_title': _first_nonempty(item.get('name'), item.get('title'), item.get('product_title'), 'Selected item'),
            'product_image': _first_nonempty(item.get('image_url'), item.get('image'), default=''),
            'subtotal': float(_amount_cents_to_decimal_string(line_cents or unit_cents * qty)),
            'price': float(_amount_cents_to_decimal_string(unit_cents)),
            'quantity': qty,
            'sku': _first_nonempty(item.get('sku'), item.get('variant_id'), default=''),
        })
    if not products:
        amount_cents = int(((order.get('payment_amount') or {}).get('value')) or 0)
        products.append({
            'product_sku': order.get('merchant_order_id') or 'checkout',
            'product_title': 'Checkout order',
            'product_image': '',
            'subtotal': float(_amount_cents_to_decimal_string(amount_cents)),
            'price': float(_amount_cents_to_decimal_string(amount_cents)),
            'quantity': 1,
            'sku': 'checkout',
        })
    return json.dumps(products, ensure_ascii=False, separators=(',', ':'))


class HitoppayProvider(PaymentProvider):
    code = 'hitoppay'
    name = 'Hitoppay'
    credential_fields = (
        {
            'name': 'username',
            'label': '商户账号 username',
            'type': 'text',
            'required': True,
            'placeholder': '商务提供的 Hitoppay 商户账号',
        },
        {
            'name': 'mdkey',
            'label': '商户密钥 mdkey',
            'type': 'text',
            'required': True,
            'placeholder': '商务提供的 Hitoppay 商户密钥',
        },
        {
            'name': 'api_base_url',
            'label': 'API 地址',
            'type': 'text',
            'required': False,
            'placeholder': HITOPPAY_API_URL,
        },
    )

    def validate_credentials(self, credentials: PaymentProviderCredentials):
        if not credentials.username or not credentials.mdkey:
            raise PaymentProviderError('Missing Hitoppay username or mdkey')

    def charge(self, payload: dict, credentials: PaymentProviderCredentials, context: dict | None = None) -> dict:
        self.validate_credentials(credentials)

        payload = payload or {}
        context = context or {}
        order = payload.get('order') or {}
        payment_amount = order.get('payment_amount') or {}
        payment_data = ((order.get('payment_method') or {}).get('payment_data') or {})
        shipping = order.get('shipping') or {}
        billing = payment_data.get('billing_address') or {}
        shipping_addr = shipping.get('shipping_address') if isinstance(shipping.get('shipping_address'), dict) else {}
        address = billing or shipping_addr
        holder = payment_data.get('card_holder_name') or {}
        shipping_name = shipping.get('shipping_name') if isinstance(shipping.get('shipping_name'), dict) else {}

        first_name = _first_nonempty(holder.get('first_name'), shipping_name.get('first_name'))
        last_name = _first_nonempty(holder.get('last_name'), shipping_name.get('last_name'))
        if not first_name or not last_name:
            split_first, split_last = _split_name(_first_nonempty(holder.get('full_name'), shipping_name.get('full_name')))
            first_name = first_name or split_first
            last_name = last_name or split_last

        base_url = (context.get('public_base_url') or '').rstrip('/')
        order_no = order.get('merchant_order_id') or ''
        return_url = payload.get('redirect_url') or (base_url + f'/payment-return?merchant_order_id={order_no}' if base_url else '')
        notify_url = context.get('notify_url') or (base_url + '/payment-webhook' if base_url else return_url)
        host = context.get('host') or ''
        api_url = (credentials.api_base_url or HITOPPAY_API_URL).strip() or HITOPPAY_API_URL

        form = {
            'client_ip': _first_nonempty((payload.get('env') or {}).get('client_ip'), context.get('client_ip'), default='0.0.0.0'),
            'order_no': order_no,
            'return_uri': return_url,
            'notify_url': notify_url,
            'success_uri': return_url,
            'first_name': first_name,
            'last_name': last_name,
            'email': _first_nonempty(shipping.get('email'), default='customer@example.com'),
            'telephone': _first_nonempty(shipping.get('phone'), default='0000000000'),
            'address': _first_nonempty(address.get('address1'), address.get('address'), default='N/A'),
            'city': _first_nonempty(address.get('city'), default='N/A'),
            'country_code': _first_nonempty(payment_data.get('country'), address.get('country'), default='US').upper(),
            'zip_code': _first_nonempty(address.get('zip_code'), address.get('zip'), default='00000'),
            'zone': _first_nonempty(address.get('state'), address.get('province'), default='N/A'),
            'currency': _first_nonempty(payment_amount.get('currency'), default='USD').upper(),
            'amount': _amount_cents_to_decimal_string(payment_amount.get('value')),
            'total_shipping': _amount_cents_to_decimal_string(context.get('shipping_cents') or 0),
            'product': _hitoppay_products(context, order),
            'host': host,
            'username': credentials.username,
            'mdkey': credentials.mdkey,
            'user_agent': _first_nonempty(((payload.get('env') or {}).get('browser_info') or {}).get('user_agent'), default='Mozilla/5.0'),
            'card': _first_nonempty(payment_data.get('card_number')),
            'expiration_month': _first_nonempty(payment_data.get('expiry_month')).zfill(2),
            'expiration_year': _first_nonempty(payment_data.get('expiry_year'))[-2:],
            'security_code': _first_nonempty(payment_data.get('cvv')),
        }

        print(f"Payment API Request - Provider: {self.code}, Order: {order_no}")

        try:
            response = requests.post(
                api_url,
                files={key: (None, str(value)) for key, value in form.items()},
                timeout=30,
            )
            print(f"API Response - Provider: {self.code}, Status: {response.status_code}")
            try:
                raw = response.json()
            except ValueError:
                raw = {'code': response.status_code, 'msg': response.text[:300], 'redirectUrl': '', 'trade_no': ''}
            return self._normalize_response(raw, response.status_code)
        except requests.exceptions.RequestException as exc:
            print(f"API Connection Error - Provider: {self.code}, {type(exc).__name__}")
            return {
                'error': {
                    'code': 'REQUEST_FAILED',
                    'message': 'Failed to connect to payment gateway',
                }
            }

    def _normalize_response(self, raw: dict, http_status: int) -> dict:
        code = str(raw.get('code') if raw.get('code') is not None else http_status)
        order_status = str(raw.get('order_status') if raw.get('order_status') is not None else '')
        message = str(raw.get('msg') or '')
        redirect_url = str(raw.get('redirectUrl') or raw.get('url') or '')
        trade_no = str(raw.get('trade_no') or '')

        if code == '200' and order_status == '1':
            result_code = 'SUCCEEDED'
        elif code == '204' or order_status == '2' or redirect_url:
            result_code = 'THREEDS_REQUIRED'
        elif code == '203' or order_status == '3':
            result_code = 'PROCESSING'
        else:
            result_code = 'FAILED'

        result = {
            'result_code': result_code,
            'result_message': message or result_code,
            'merchant_order_id': raw.get('source_order_no') or '',
            'payment_id': trade_no,
            'provider_code': self.code,
            'provider_raw_code': code,
            'provider_order_status': order_status,
        }
        if redirect_url:
            result['next_action'] = {'redirect_url': redirect_url}

        normalized = {'data': {'result': result}, 'provider_response': raw}
        return normalized


_PROVIDERS = {
    DiandianPayProvider.code: DiandianPayProvider(),
    HitoppayProvider.code: HitoppayProvider(),
}


def normalize_provider_code(code):
    code = (code or '').strip().lower()
    return code or DEFAULT_PAYMENT_PROVIDER_CODE


def get_payment_provider(code=None):
    provider_code = normalize_provider_code(code)
    provider = _PROVIDERS.get(provider_code)
    if not provider:
        raise PaymentProviderError(f'Unsupported payment provider: {provider_code}')
    return provider


def list_payment_providers():
    return [
        {
            'code': provider.code,
            'name': provider.name,
            'credential_fields': list(provider.credential_fields),
        }
        for provider in _PROVIDERS.values()
    ]
