"""店匠 Open API 客户端（按分部配置，Token 加密存库）。"""
import json
import os
import re
import requests
from datetime import datetime
from urllib.parse import quote, urljoin, urlparse
from crypto_utils import encrypt_blob, decrypt_blob

STORE_HOST_RE = re.compile(
    r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.myshoplaza\.com$',
    re.IGNORECASE,
)
REQUEST_TIMEOUT = 20
SCRIPT_EVENT_TYPE = 'zf_headless_checkout'
APP_PROXY_REAL_PATH = 'zf-checkout'
THEME_BRIDGE_MARKER = 'zf-headless-checkout'
THEME_BRIDGE_SNIPPET = 'zf-checkout-bridge.liquid'
THEME_GUARD_SNIPPET = 'zf-checkout-guard.liquid'
THEME_GUARD_RENDER = "{% render 'zf-checkout-guard' %}"
THEME_BRIDGE_RENDER = "{% render 'zf-checkout-bridge' %}"
SHOPLAZZA_API_VERSIONS = {'2020-01', '2020-07', '2025-06'}
DEFAULT_API_VERSION = '2020-01'
MANAGEMENT_API_VERSION = '2025-06'
DISCOUNT_SOURCE_MODES = {'local', 'shoplazza', 'shoplazza_first'}
SHOPLAZZA_FALLBACK_IMAGE_URL = 'https://via.placeholder.com/800x800.png?text=Product'


def normalize_store_host(raw: str) -> str:
    """peptila.myshoplaza.com 或带 https:// 的完整 URL → 纯 host。"""
    s = (raw or '').strip().lower()
    if not s:
        return ''
    s = re.sub(r'^https?://', '', s)
    s = s.split('/')[0].split('?')[0].strip()
    return s


def validate_store_host(host: str) -> bool:
    return bool(host) and bool(STORE_HOST_RE.match(host))


def normalize_api_version(version: str) -> str:
    value = (version or DEFAULT_API_VERSION).strip()
    return value if value in SHOPLAZZA_API_VERSIONS else DEFAULT_API_VERSION


def set_branch_access_token(branch, token: str | None):
    """写入或清空加密 Token；空字符串表示不修改（由调用方判断）。"""
    t = (token or '').strip()
    if not t:
        return
    branch.shoplazza_token_enc = encrypt_blob({'access_token': t})


def clear_branch_access_token(branch):
    branch.shoplazza_token_enc = None


def get_branch_access_token(branch) -> str | None:
    if not branch or not branch.shoplazza_token_enc:
        return None
    blob = decrypt_blob(branch.shoplazza_token_enc)
    if not blob:
        return None
    return (blob.get('access_token') or '').strip() or None


def openapi_base(branch, api_version: str | None = None) -> str:
    ver = normalize_api_version(api_version or getattr(branch, 'shoplazza_api_version', '') or DEFAULT_API_VERSION)
    host = normalize_store_host(branch.shoplazza_store_host or '')
    return f'https://{host}/openapi/{ver}'


def branch_api_ready(branch) -> bool:
    return (
        branch
        and branch.branch_type == 'shoplazza'
        and validate_store_host(normalize_store_host(branch.shoplazza_store_host or ''))
        and bool(get_branch_access_token(branch))
    )


def _extract_shop(data: dict) -> dict:
    shop = data.get('shop') or data.get('data') or data
    return shop if isinstance(shop, dict) else {}


def _clean_display_name(value: str, max_length: int = 150) -> str:
    return re.sub(r'\s+', ' ', str(value or '')).strip()[:max_length]


def _clean_product_title(value: str) -> str:
    title = _clean_display_name(value, 200)
    title = re.sub(r'\s*\(\s*delete\s+me\s*\)\s*', ' ', title, flags=re.IGNORECASE)
    return _clean_display_name(title, 200) or 'Selected item'


def _shop_logo(shop: dict) -> str:
    for key in ('logo', 'logo_url', 'logoUrl', 'image', 'image_url'):
        value = shop.get(key)
        if isinstance(value, str) and value.startswith(('http://', 'https://')):
            return value[:1000]
        if isinstance(value, dict):
            src = value.get('src') or value.get('url')
            if isinstance(src, str) and src.startswith(('http://', 'https://')):
                return src[:1000]
    return ''


def _valid_logo_url(url: str) -> str:
    value = (url or '').strip()
    if not value.startswith(('http://', 'https://')):
        return ''
    return value[:1000]


def _public_image_url(url: str) -> str:
    return _valid_logo_url(url)


def _storefront_logo(branch) -> str:
    """Best-effort fallback: detect the storefront header logo when /shop has no logo."""
    host = normalize_store_host(getattr(branch, 'shoplazza_store_host', '') or '')
    if not validate_store_host(host):
        return ''
    try:
        r = requests.get(f'https://{host}/', timeout=REQUEST_TIMEOUT, headers={'Accept': 'text/html'})
        r.raise_for_status()
    except requests.RequestException:
        return ''
    html = r.text[:500000]

    def absolute(src: str) -> str:
        src = (src or '').strip()
        if not src or src.startswith(('data:', 'javascript:')):
            return ''
        if src.startswith('//'):
            src = 'https:' + src
        return _valid_logo_url(urljoin(f'https://{host}/', src))

    logo_img = re.search(
        r'<(?:img|spz-img)\b(?=[^>]*(?:class|id|alt)=["\'][^"\']*logo[^"\']*["\'])(?=[^>]*\bsrc=["\']([^"\']+)["\'])[^>]*>',
        html,
        flags=re.IGNORECASE,
    )
    if logo_img:
        url = absolute(logo_img.group(1))
        if url:
            return url
    logo_block_img = re.search(
        r'class=["\'][^"\']*logo[^"\']*["\'][\s\S]{0,2500}?<(?:img|spz-img)\b[^>]*\bsrc=["\']([^"\']+)["\']',
        html,
        flags=re.IGNORECASE,
    )
    if logo_block_img:
        url = absolute(logo_block_img.group(1))
        if url:
            return url
    for pattern in (
        r'<meta\b[^>]*(?:property|name)=["\'](?:og:image|twitter:image)["\'][^>]*content=["\']([^"\']+)["\']',
        r'<link\b[^>]*rel=["\'][^"\']*(?:icon|apple-touch-icon)[^"\']*["\'][^>]*href=["\']([^"\']+)["\']',
    ):
        match = re.search(pattern, html, flags=re.IGNORECASE)
        if match:
            url = absolute(match.group(1))
            if url:
                return url
    return ''


def fetch_shop_identity(branch) -> dict:
    """Fetch public Shoplazza store name/logo from /shop."""
    if not branch_api_ready(branch):
        return {}
    data = _api_get(branch, '/shop')
    shop = _extract_shop(data)
    logo = _shop_logo(shop) or _storefront_logo(branch)
    return {
        'name': _clean_display_name(shop.get('name') or ''),
        'logo': logo,
    }


def sync_branch_store_name(branch) -> str:
    """Best-effort sync of the Shoplazza store name onto the branch record."""
    identity = fetch_shop_identity(branch)
    name = identity.get('name') or ''
    if name:
        branch.shoplazza_store_name = name
    if identity.get('logo'):
        branch.shoplazza_store_logo = identity['logo']
    return name


def test_connection(branch) -> tuple[bool, str]:
    """探测 /shop，返回 (成功, 消息)。"""
    if branch.branch_type != 'shoplazza':
        return False, '该分部不是店匠类型'
    host = normalize_store_host(branch.shoplazza_store_host or '')
    if not validate_store_host(host):
        return False, '店铺域名格式无效（示例：yourstore.myshoplaza.com）'
    token = get_branch_access_token(branch)
    if not token:
        return False, '请先保存 Access Token'
    url = f'{openapi_base(branch)}/shop'
    try:
        r = requests.get(
            url,
            headers={'Access-Token': token, 'Accept': 'application/json'},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException as e:
        return False, f'网络错误：{type(e).__name__}'
    if r.status_code == 200:
        try:
            data = r.json()
            name = _clean_display_name(_extract_shop(data).get('name') or '')
        except ValueError:
            name = ''
        if name:
            branch.shoplazza_store_name = name
            logo = _shop_logo(_extract_shop(data))
            if logo:
                branch.shoplazza_store_logo = logo
        channel_note = ''
        try:
            channels = refresh_payment_channels_snapshot(branch)
            channel_note = f'；已读取支付渠道 {len(channels)} 个'
        except Exception as exc:
            channel_note = f'；支付渠道接口不可用，需手动填写 name/channel/method：{str(exc)[:120]}'
        return True, f'连接成功{(" — " + name) if name else ""}{channel_note}'
    if r.status_code in (401, 403):
        return False, 'Token 无效或应用权限不足（401/403）'
    return False, f'店匠返回 HTTP {r.status_code}'


def _api_get(branch, path: str) -> dict:
    return _api_request(branch, 'GET', path)


def _api_request(branch, method: str, path: str, **kwargs) -> dict:
    token = get_branch_access_token(branch)
    if not token:
        raise ValueError('Shoplazza token is not configured')
    api_version = kwargs.pop('api_version', None)
    url = f'{openapi_base(branch, api_version=api_version)}{path}'
    headers = {'Access-Token': token, 'Accept': 'application/json'}
    if 'json' in kwargs:
        headers['Content-Type'] = 'application/json'
    r = requests.request(
        method,
        url,
        headers=headers,
        timeout=REQUEST_TIMEOUT,
        **kwargs,
    )
    if r.status_code == 401 or r.status_code == 403:
        raise ValueError('Shoplazza token is invalid or missing permissions')
    if r.status_code == 404:
        raise ValueError(f'Shoplazza API endpoint not found: {path}')
    if r.status_code >= 400:
        detail = ''
        try:
            detail = str(r.json())[:240]
        except ValueError:
            detail = r.text[:240]
        raise ValueError(f'Shoplazza API returned HTTP {r.status_code}: {detail}')
    if r.status_code == 204 or not r.text.strip():
        return {}
    try:
        return r.json()
    except ValueError as e:
        raise ValueError('Shoplazza API returned invalid JSON') from e


def _management_api_request(branch, method: str, path: str, **kwargs) -> dict:
    """Theme/App Proxy/modern Script Tag APIs live under the 2025-06 surface."""
    return _api_request(branch, method, path, api_version=MANAGEMENT_API_VERSION, **kwargs)


def _management_api_get(branch, path: str) -> dict:
    return _management_api_request(branch, 'GET', path)


def _raw_management_probe(branch, method: str, path: str) -> dict:
    token = get_branch_access_token(branch)
    if not token:
        return {'method': method, 'path': path, 'error': 'Shoplazza token is not configured'}
    url = f'{openapi_base(branch, api_version=MANAGEMENT_API_VERSION)}{path}'
    try:
        response = requests.request(
            method,
            url,
            headers={'Access-Token': token, 'Accept': 'application/json'},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        return {'method': method, 'path': path, 'error': type(exc).__name__}
    body = ''
    try:
        body = response.json()
    except ValueError:
        body = response.text[:2000]
    return {
        'method': method,
        'path': path,
        'status_code': response.status_code,
        'body': body,
    }


def diagnose_theme_integration(branch) -> str:
    """Return raw Shoplazza theme/App Proxy responses for non-guess debugging."""
    if branch.branch_type != 'shoplazza':
        return '该分部不是店匠类型'
    if not branch_api_ready(branch):
        return '请先配置店匠店铺域名和 Access Token'
    configured_theme_id = _clean_theme_id(getattr(branch, 'shoplazza_theme_id', '') or '')
    probes = []
    themes_probe = _raw_management_probe(branch, 'GET', '/themes')
    probes.append(themes_probe)
    default_probe = _raw_management_probe(branch, 'GET', '/themes/default-theme')
    probes.append(default_probe)
    theme_id = configured_theme_id
    theme_source = 'configured' if configured_theme_id else ''
    if not theme_id and isinstance(themes_probe.get('body'), dict):
        try:
            candidates = [theme for theme in _extract_themes(themes_probe.get('body') or {}) if _theme_id_from_node(theme)]
            if candidates:
                selected = sorted(candidates, key=_main_theme_rank)[0]
                if _main_theme_rank(selected)[0] < 9:
                    theme_id = _theme_id_from_node(selected)
                    theme_source = 'themes_list'
        except Exception:
            pass
    if not theme_id and isinstance(default_probe.get('body'), dict):
        body = default_probe.get('body') or {}
        node = body.get('theme') or body.get('default_theme') or body.get('data') or body
        if isinstance(node, dict):
            try:
                theme_id = _clean_theme_id(node.get('id') or node.get('theme_id') or node.get('themeId') or node.get('uuid') or '')
                if theme_id:
                    theme_source = 'default_theme'
            except ValueError:
                theme_id = ''
    if theme_id:
        encoded_theme_id = quote(theme_id, safe='')
        probes.extend([
            _raw_management_probe(branch, 'GET', f'/themes/{encoded_theme_id}/doctree'),
            _raw_management_probe(branch, 'GET', f'/themes/{encoded_theme_id}/doc?type=layout&location=theme.liquid'),
            _raw_management_probe(branch, 'GET', f'/themes/{encoded_theme_id}/doc?type=layout&location=layout%2Ftheme.liquid'),
            _raw_management_probe(branch, 'GET', f'/themes/{encoded_theme_id}/doc?type=snippets&location={quote(THEME_GUARD_SNIPPET, safe="")}'),
            _raw_management_probe(branch, 'GET', f'/themes/{encoded_theme_id}/doc?type=snippets&location={quote(THEME_BRIDGE_SNIPPET, safe="")}'),
            _raw_management_probe(branch, 'GET', f'/themes/{encoded_theme_id}/doc/version-records'),
        ])
    probes.extend([
        _raw_management_probe(branch, 'GET', '/app-proxies'),
        _raw_management_probe(branch, 'GET', f'/script_tags?event_type={SCRIPT_EVENT_TYPE}'),
        _raw_management_probe(branch, 'GET', '/script_tags'),
    ])
    payload = {
        'management_api_version': MANAGEMENT_API_VERSION,
        'configured_theme_id': configured_theme_id,
        'effective_theme_id': theme_id,
        'theme_source': theme_source,
        'probes': probes,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)[:12000]


def _script_tag_payload(script_src: str, display_scope: str = 'all') -> dict:
    """v2022 `script_tags_new` expects fields at the top level."""
    payload = {
        'src': script_src,
        'event': 'onload',
        'event_type': SCRIPT_EVENT_TYPE,
    }
    scope = (display_scope or '').strip()
    if scope:
        payload['display_scope'] = scope
    return payload


def _post_script_tag(branch, payload: dict) -> dict:
    """Create script tag, preferring script_tags_new then legacy script_tags."""
    try:
        legacy = dict(payload)
        legacy.pop('event', None)
        return _management_api_request(branch, 'POST', '/script_tags', json=legacy)
    except ValueError as modern_exc:
        legacy = dict(payload)
        legacy.pop('event', None)
        try:
            return _api_request(branch, 'POST', '/script_tags_new', json=payload)
        except ValueError as legacy_new_exc:
            try:
                return _api_request(branch, 'POST', '/script_tags', json=legacy)
            except ValueError:
                raise modern_exc from legacy_new_exc


def _is_endpoint_not_found(exc: Exception) -> bool:
    return 'endpoint not found' in str(exc).lower() or 'http 404' in str(exc).lower()


def _extract_script_tags(data: dict) -> list[dict]:
    out = []

    def visit(node):
        if isinstance(node, list):
            for child in node:
                visit(child)
            return
        if not isinstance(node, dict):
            return
        tag = node.get('script_tag') or node.get('script_tag_new')
        if isinstance(tag, dict):
            out.append(tag)
        if any(key in node for key in ('src', 'event_type', 'script_tag_id', 'display_scope')) and (
            node.get('id') or node.get('script_tag_id') or node.get('src')
        ):
            out.append(node)
        for key in ('script_tags', 'script_tags_new', 'data', 'items', 'list', 'records'):
            visit(node.get(key))

    visit(data)
    deduped = []
    seen = set()
    for tag in out:
        key = str(tag.get('id') or tag.get('script_tag_id') or tag.get('src') or json.dumps(tag, sort_keys=True, ensure_ascii=False, default=str))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(tag)
    return deduped


def _extract_script_tag_id(data: dict) -> str:
    for tag in _extract_script_tags(data):
        tag_id = _script_tag_id(tag)
        if tag_id:
            return tag_id
    if isinstance(data, dict):
        return str(data.get('id') or data.get('script_tag_id') or data.get('uuid') or '').strip()
    return ''


def _script_tag_id(tag: dict) -> str:
    if not isinstance(tag, dict):
        return ''
    return str(tag.get('id') or tag.get('script_tag_id') or tag.get('uuid') or '').strip()


def _script_tag_src(tag: dict) -> str:
    if not isinstance(tag, dict):
        return ''
    return str(tag.get('src') or tag.get('url') or tag.get('script_url') or tag.get('source') or '').strip()


def list_script_tags(branch) -> list[dict]:
    errors = []
    all_tags = []
    for path, use_management in (
        (f'/script_tags?event_type={SCRIPT_EVENT_TYPE}', True),
        ('/script_tags', True),
        (f'/script_tags?limit=250', True),
        (f'/script_tags_new?event_type={SCRIPT_EVENT_TYPE}', False),
        ('/script_tags_new', False),
        ('/script_tags', False),
    ):
        try:
            tags = _extract_script_tags(
                _management_api_request(branch, 'GET', path) if use_management else _api_request(branch, 'GET', path)
            )
            all_tags.extend(tags)
        except ValueError as exc:
            errors.append(str(exc))
            continue
    deduped = []
    seen = set()
    for tag in all_tags:
        key = _script_tag_id(tag) or _script_tag_src(tag) or json.dumps(tag, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(tag)
    if deduped or not errors:
        return deduped
    raise ValueError('Shoplazza API rejected all script tag list endpoints: ' + ' | '.join(errors[-3:]))


def get_script_tag(branch, script_tag_id: str) -> dict:
    sid = (script_tag_id or '').strip()
    if not sid:
        return {}
    errors = []
    for path, use_management in (
        (f'/script_tags/{sid}', True),
        (f'/script_tags_new/{sid}', False),
        (f'/script_tags/{sid}', False),
    ):
        try:
            tags = _extract_script_tags(
                _management_api_request(branch, 'GET', path) if use_management else _api_request(branch, 'GET', path)
            )
            if tags:
                return tags[0]
        except ValueError as exc:
            errors.append(str(exc))
            continue
    return {}


def delete_script_tag(branch, script_tag_id: str):
    sid = (script_tag_id or '').strip()
    if not sid:
        return
    errors = []
    for path, use_management in (
        (f'/script_tags/{sid}', True),
        (f'/script_tags_new/{sid}', False),
        (f'/script_tags/{sid}', False),
    ):
        try:
            if use_management:
                _management_api_request(branch, 'DELETE', path)
            else:
                _api_request(branch, 'DELETE', path)
            return
        except ValueError as exc:
            errors.append(str(exc))
            if not _is_endpoint_not_found(exc):
                raise
    # Already gone on both endpoints; treat as successful cleanup.
    return


def bind_checkout_script(branch, script_src: str) -> tuple[bool, str]:
    """把当前分部的跳转脚本注入店匠 Script Tag。"""
    if branch.branch_type != 'shoplazza':
        return False, '该分部不是店匠类型'
    if not branch_api_ready(branch):
        return False, '请先保存店铺域名和 Access Token'
    parsed = urlparse(script_src or '')
    if parsed.scheme != 'https' or parsed.hostname in ('127.0.0.1', 'localhost'):
        return False, '店匠要求脚本地址必须是公网 HTTPS，不能使用本地 localhost/127.0.0.1'

    # 先清理同 event_type 或同 src 的旧脚本，避免重复拦截 checkout。
    try:
        for tag in list_script_tags(branch):
            tag_id = _script_tag_id(tag)
            tag_src = _script_tag_src(tag)
            if tag_id and (tag_src == script_src or tag.get('event_type') == SCRIPT_EVENT_TYPE):
                delete_script_tag(branch, tag_id)
    except ValueError:
        # 如果列表接口不支持 event_type，继续尝试创建，让错误集中在创建结果里。
        pass

    data = _post_script_tag(branch, _script_tag_payload(script_src, display_scope='all'))
    script_id = _extract_script_tag_id(data)
    branch.shoplazza_script_tag_id = script_id or branch.shoplazza_script_tag_id
    branch.shoplazza_script_status = 'bound'
    branch.shoplazza_script_bound_at = datetime.utcnow()
    return True, f'已绑定店匠脚本{(" #" + script_id) if script_id else ""}'


def build_sync_guard_inline_js(slug: str, checkout_start_url: str, app_proxy_checkout_url: str = '') -> str:
    """极早同步 guard：拦 /checkout 导航 + spz-cart.checkout + checkout 页 session 恢复。"""
    storage_key = f'__zfShoplazzaCartSessionV2_{slug}'
    guard_flag = f'__zfShoplazzaGuard_{slug}'
    redirect_base = (app_proxy_checkout_url or checkout_start_url or '').strip()
    return (
        f'(function(){{try{{var G={json.dumps(guard_flag)};if(window[G])return;window[G]=1;'
        f'var k={json.dumps(storage_key)},rk={json.dumps("__zfShoplazzaLastReturnUrl_" + slug)},u={json.dumps(redirect_base)},au={json.dumps(app_proxy_checkout_url or "")};'
        f'function ic(v){{try{{var p=new URL(String(v||""),location.origin).pathname.toLowerCase();'
        f'return p.indexOf("/checkout")>=0&&p.indexOf("checkout-start")<0;}}catch(e){{'
        f'var s=String(v||"").toLowerCase();return s.indexOf("checkout")>=0&&s.indexOf("checkout-start")<0;}}}}'
        f'function bp(v){{try{{var p=new URL(String(v||""),location.origin).pathname.toLowerCase().replace(/\\/+$/,"");'
        f'if(p==="/apps/zf-checkout")return true;if(au){{var ap=new URL(au,location.origin).pathname.toLowerCase().replace(/\\/+$/,"");if(p===ap)return true;}}return false;}}catch(e){{return false;}}}}'
        f'function sr(v){{try{{var x=new URL(String(v||""),location.origin);'
        f'if(x.origin===location.origin&&!ic(x.href)&&!bp(x.href)){{try{{sessionStorage.setItem(rk,x.href);localStorage.setItem(rk,x.href);}}catch(e){{}}return x.href;}}}}catch(e){{}}return "";}}'
        f'function cr(){{try{{var c=new URL(location.href);var h=sr(c.href);if(h)return h;'
        f'if(document.referrer){{var r=new URL(document.referrer,location.origin);'
        f'h=sr(r.href);if(h)return h;}}'
        f'var s=sr(sessionStorage.getItem(rk)||"")||sr(localStorage.getItem(rk)||"");if(s)return s;}}catch(e){{}}return location.origin;}}'
        f'function rc(){{var s="";try{{s=localStorage.getItem(k)||"";}}catch(e){{}}'
        f'if(s){{location.replace(u+"?cart_session="+encodeURIComponent(s)+'
        f'"&return_url="+encodeURIComponent(cr()));return 1;}}return 0;}}'
        f'function hs(src){{try{{if(typeof window.__zfStartShoplazzaCheckout==="function")return window.__zfStartShoplazzaCheckout(src||"guard")?1:0;}}catch(e){{}}return 0;}}'
        f'var p=(location.pathname||"").toLowerCase();'
        f'if(p.indexOf("/checkout")>=0&&p.indexOf("checkout-start")<0)rc();'
        f'function blk(src,v){{if(!ic(v))return 0;if(rc())return 1;if(hs(src))return 1;'
        f'try{{window.__zfPendingCheckoutIntercept=src||"guard";}}catch(e){{}}return 0;}}'
        f'try{{var loc=location,na=loc.assign.bind(loc),nr=loc.replace.bind(loc);'
        f'loc.assign=function(v){{if(blk("assign",v))return;return na(v);}};'
        f'loc.replace=function(v){{if(blk("replace",v))return;return nr(v);}};'
        f'var proto=Object.getPrototypeOf(loc),hd=Object.getOwnPropertyDescriptor(proto,"href")||'
        f'Object.getOwnPropertyDescriptor(loc,"href");'
        f'if(hd&&hd.set){{var hs=hd.set;Object.defineProperty(loc,"href",{{configurable:1,'
        f'enumerable:hd.enumerable!==0,get:hd.get?function(){{return hd.get.call(loc);}}:'
        f'function(){{return loc.toString();}},set:function(v){{if(blk("href",v))return;hs.call(loc,v);}}'
        f'}});}}}}catch(e){{}}'
        f'function pg(Cls,t){{if(!Cls||!Cls.prototype||Cls.prototype.__zfGuardCheckout)return;'
        f'var nat=Cls.prototype.checkout;if(typeof nat!=="function")return;'
        f'Cls.prototype.__zfGuardCheckout=1;Cls.prototype.checkout=function(){{'
        f'try{{window.__zfPendingCheckoutIntercept=t||"spz-cart";}}catch(e){{}}if(rc())return;if(hs(t||"spz-cart"))return;if(nat)return nat.apply(this,arguments);}};}}'
        f'if(window.customElements&&customElements.whenDefined){{'
        f'["spz-cart","spz-checkout"].forEach(function(t){{try{{var C=customElements.get(t);if(C)pg(C,t);}}catch(e){{}}'
        f'customElements.whenDefined(t).then(function(C){{pg(C,t);}}).catch(function(){{}});}});}}'
        f'}}catch(e){{}}}})();'
    )


def build_custom_code_snippet(
    script_src: str,
    slug: str,
    checkout_start_url: str,
    *,
    scope: str = 'cart',
    app_proxy_checkout_url: str = '',
) -> str:
    """店匠 Custom Code App 可粘贴 bootstrap（Cart / PDP 等页）。"""
    scope = (scope or 'cart').strip().lower()
    scope_labels = {
        'cart': 'Cart 购物车页',
        'pdp': 'Product landing 商详页（Buy Now）',
        'all': '全站推荐页（Cart + PDP）',
    }
    label = scope_labels.get(scope, scope_labels['cart'])
    guard_js = build_sync_guard_inline_js(slug, checkout_start_url, app_proxy_checkout_url)
    return (
        f'<!-- {THEME_BRIDGE_MARKER} scope={scope} — paste on: {label} -->\n'
        f'<script>{guard_js}</script>\n'
        f'<script defer src="{script_src}"></script>\n'
    )


def _theme_doc_content(data: dict) -> str:
    # Do not treat generic "code" as file content: Shoplazza wraps success
    # responses as {"code": "Success", ...}, and writing that would corrupt layouts.
    content_keys = ('content', 'value', 'body', 'source', 'text')
    container_keys = (
        'doc', 'theme_file', 'data', 'asset', 'file', 'theme_asset',
        'result', 'item', 'record',
    )

    def visit(node, depth: int = 0) -> str:
        if depth > 8:
            return ''
        if isinstance(node, list):
            for child in node:
                found = visit(child, depth + 1)
                if found:
                    return found
            return ''
        if not isinstance(node, dict):
            return ''
        for key in content_keys:
            value = node.get(key)
            if isinstance(value, str) and value:
                return value
        for key in container_keys:
            if key in node:
                found = visit(node.get(key), depth + 1)
                if found:
                    return found
        return ''

    content = visit(data)
    if content:
        return str(content)
    return ''


def _looks_like_theme_source(doc_type: str, content: str) -> bool:
    text = (content or '').strip()
    if not text:
        return False
    lowered = text.lower()
    if lowered in ('success', 'ok', 'true', 'false', 'null', '{}', '[]'):
        return False
    doc_type = (doc_type or '').strip().lower()
    if doc_type == 'layout':
        return any(token in text for token in ('<html', '<head', '<body', '</head>', '</body>', '{%', '{{'))
    if doc_type == 'snippets':
        return any(token in text for token in ('<script', '{%', '{{', THEME_BRIDGE_MARKER, 'render '))
    return True


def _theme_doc_items(data) -> list[dict]:
    items = []
    group_types = {
        'layouts': 'layout',
        'layout': 'layout',
        'templates': 'templates',
        'template': 'templates',
        'sections': 'sections',
        'section': 'sections',
        'snippets': 'snippets',
        'snippet': 'snippets',
        'assets': 'assets',
        'asset': 'assets',
        'configs': 'configs',
        'config': 'configs',
        'locales': 'locales',
        'locale': 'locales',
    }

    def visit(node, inferred_type: str = ''):
        if isinstance(node, dict):
            loc = node.get('location') or node.get('path') or node.get('key') or node.get('name')
            doc_type = (
                node.get('type')
                or node.get('doc_type')
                or node.get('directory')
                or node.get('folder')
                or inferred_type
            )
            if loc:
                items.append({'location': str(loc), 'type': str(doc_type or '')})
            for key, item_type in group_types.items():
                visit(node.get(key), item_type)
            for key in ('children', 'items', 'files', 'docs', 'nodes'):
                visit(node.get(key), inferred_type)
        elif isinstance(node, list):
            for child in node:
                visit(child, inferred_type)

    visit(data.get('doctree') or data.get('doc_tree') or data.get('tree') or data.get('data') or data)
    return items


def _extract_themes(data: dict) -> list[dict]:
    raw = data.get('themes') or data.get('theme_list') or data.get('items') or data.get('data') or []
    if isinstance(raw, dict):
        for key in ('themes', 'items', 'list', 'records', 'data'):
            if isinstance(raw.get(key), list):
                raw = raw.get(key)
                break
        else:
            raw = [raw]
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def _theme_id_from_node(theme: dict) -> str:
    try:
        return _clean_theme_id(
            theme.get('id')
            or theme.get('theme_id')
            or theme.get('themeId')
            or theme.get('uuid')
            or ''
        )
    except ValueError:
        return ''


def _main_theme_rank(theme: dict) -> tuple[int, str]:
    text = ' '.join(str(theme.get(k) or '') for k in (
        'role', 'status', 'state', 'name', 'title', 'type', 'publish_status'
    )).lower()
    booleans = {
        key for key in ('main', 'published', 'is_published', 'default', 'is_default', 'active', 'current')
        if theme.get(key) is True or str(theme.get(key)).strip().lower() in ('true', '1', 'yes', 'on')
    }
    if 'main' in text or 'main' in booleans:
        return (0, _theme_id_from_node(theme))
    if 'published' in text or 'live' in text or '已发布' in text or 'published' in booleans or 'is_published' in booleans:
        return (1, _theme_id_from_node(theme))
    if 'default' in text or 'default' in booleans or 'is_default' in booleans or 'active' in booleans or 'current' in booleans:
        return (2, _theme_id_from_node(theme))
    return (9, _theme_id_from_node(theme))


def _get_main_theme_id_from_list(branch) -> str:
    data = _management_api_get(branch, '/themes')
    candidates = [theme for theme in _extract_themes(data) if _theme_id_from_node(theme)]
    if not candidates:
        return ''
    selected = sorted(candidates, key=_main_theme_rank)[0]
    if _main_theme_rank(selected)[0] >= 9:
        return ''
    theme_id = _theme_id_from_node(selected)
    if theme_id:
        branch.shoplazza_theme_id = theme_id
    return theme_id


def _theme_doc_targets_from_doctree(branch, theme_id: str) -> list[tuple[str, str]]:
    try:
        data = _management_api_get(branch, f'/themes/{theme_id}/doctree')
    except ValueError:
        return []
    targets = []
    for item in _theme_doc_items(data):
        raw_location = (item.get('location') or '').strip().lstrip('/')
        if not raw_location:
            continue
        normalized = raw_location.lower()
        if normalized.endswith('layout/theme.liquid'):
            targets.insert(0, ('layout', raw_location.split('/', 1)[1] if '/' in raw_location else raw_location))
        elif normalized == 'theme.liquid':
            targets.insert(0, ('layout', raw_location))
        elif normalized.endswith('layout/cart.liquid'):
            targets.append(('layout', raw_location.split('/', 1)[1] if '/' in raw_location else raw_location))
        elif normalized.endswith('layout/checkout.liquid'):
            targets.append(('layout', raw_location.split('/', 1)[1] if '/' in raw_location else raw_location))
    seen = set()
    out = []
    for target in targets:
        if target in seen:
            continue
        seen.add(target)
        out.append(target)
    return out


def _get_default_theme_id(branch) -> str:
    configured = _clean_theme_id(getattr(branch, 'shoplazza_theme_id', '') or '')
    if configured:
        return configured
    try:
        listed = _get_main_theme_id_from_list(branch)
        if listed:
            return listed
    except ValueError:
        pass
    data = _management_api_get(branch, '/themes/default-theme')
    theme = data.get('theme') or data.get('default_theme') or data.get('data') or data
    if isinstance(theme, dict):
        theme_id = _clean_theme_id(
            theme.get('id')
            or theme.get('theme_id')
            or theme.get('themeId')
            or theme.get('uuid')
            or ''
        )
        if theme_id:
            branch.shoplazza_theme_id = theme_id
        return theme_id
    return ''


def _get_theme_file(branch, theme_id: str, doc_type: str, location: str) -> str:
    content, _ = _get_theme_file_with_location(branch, theme_id, doc_type, location)
    return content


def _theme_location_variants(doc_type: str, location: str) -> list[str]:
    raw = (location or '').strip().lstrip('/')
    if not raw:
        return []
    variants = [raw]
    doc_type = (doc_type or '').strip().lower()
    if doc_type == 'layout':
        if raw.startswith('layout/'):
            variants.append(raw.split('/', 1)[1])
        else:
            variants.append(f'layout/{raw}')
    elif doc_type == 'snippets':
        if raw.startswith('snippets/'):
            variants.append(raw.split('/', 1)[1])
        else:
            variants.append(f'snippets/{raw}')
    out = []
    for item in variants:
        if item and item not in out:
            out.append(item)
    return out


def _get_theme_file_with_location(branch, theme_id: str, doc_type: str, location: str) -> tuple[str, str]:
    dtype = quote(doc_type, safe='')
    last_error = None
    empty_location = ''
    for candidate in _theme_location_variants(doc_type, location):
        loc = quote(candidate, safe='')
        try:
            data = _management_api_get(branch, f'/themes/{theme_id}/doc?type={dtype}&location={loc}')
        except ValueError as exc:
            last_error = exc
            continue
        content = _theme_doc_content(data)
        if content:
            return content, candidate
        empty_location = candidate
    if last_error and not empty_location:
        raise last_error
    return '', empty_location or location


def _save_theme_file(branch, theme_id: str, doc_type: str, location: str, content: str, *, create: bool = False):
    payload = {'doc': {'type': doc_type, 'location': location, 'content': content}}
    method = 'POST' if create else 'PATCH'
    try:
        _management_api_request(branch, method, f'/themes/{theme_id}/doc', json=payload)
    except ValueError as exc:
        text = str(exc).lower()
        if create and ('文件已存在' in str(exc) or 'already exists' in text or 'file exists' in text):
            _management_api_request(branch, 'PATCH', f'/themes/{theme_id}/doc', json=payload)
            return
        raise


def _theme_backup_entries(branch) -> list[dict]:
    try:
        data = json.loads(getattr(branch, 'shoplazza_theme_backup_json', '') or '[]')
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def _set_theme_backup_entries(branch, entries: list[dict]):
    branch.shoplazza_theme_backup_json = json.dumps(entries[-30:], ensure_ascii=False)


def _backup_theme_file(branch, theme_id: str, doc_type: str, location: str, content: str):
    if not _looks_like_theme_source(doc_type, content):
        raise ValueError(f'拒绝备份异常主题内容: {doc_type}/{location} preview={content[:60]!r}')
    entries = _theme_backup_entries(branch)
    key = (theme_id, doc_type, location)
    if not any((item.get('theme_id'), item.get('doc_type'), item.get('location')) == key for item in entries):
        entries.append({
            'theme_id': theme_id,
            'doc_type': doc_type,
            'location': location,
            'content': content,
            'created_at': datetime.utcnow().isoformat(),
        })
        _set_theme_backup_entries(branch, entries)


def _save_theme_file_with_backup(branch, theme_id: str, doc_type: str, location: str, content: str, *, original: str = '', create: bool = False):
    if doc_type == 'layout' and not _looks_like_theme_source(doc_type, content):
        raise ValueError(f'拒绝写入异常主题内容: {doc_type}/{location} preview={content[:60]!r}')
    if original:
        _backup_theme_file(branch, theme_id, doc_type, location, original)
    _save_theme_file(branch, theme_id, doc_type, location, content, create=create)


def restore_theme_backup(branch, theme_id: str = '') -> tuple[int, list[str]]:
    restored = 0
    errors = []
    wanted_theme_id = (theme_id or '').strip()
    for item in reversed(_theme_backup_entries(branch)):
        item_theme_id = str(item.get('theme_id') or '')
        if wanted_theme_id and item_theme_id != wanted_theme_id:
            continue
        doc_type = str(item.get('doc_type') or '')
        location = str(item.get('location') or '')
        content = item.get('content') or ''
        if not item_theme_id or not doc_type or not location or not content:
            continue
        try:
            _save_theme_file(branch, item_theme_id, doc_type, location, content, create=False)
            restored += 1
        except ValueError as exc:
            errors.append(f'{doc_type}/{location}: {str(exc)[:120]}')
    if restored:
        branch.shoplazza_theme_backup_json = None
    return restored, errors


def _ensure_theme_snippet(branch, theme_id: str, location: str, content: str):
    exists = False
    original = ''
    try:
        original = _get_theme_file(branch, theme_id, 'snippets', location)
        exists = bool(original)
    except ValueError:
        exists = False
    _save_theme_file_with_backup(branch, theme_id, 'snippets', location, content, original=original, create=not exists)
    try:
        saved = _get_theme_file(branch, theme_id, 'snippets', location)
    except ValueError:
        saved = ''
    if THEME_BRIDGE_MARKER not in saved:
        _save_theme_file_with_backup(branch, theme_id, 'snippets', location, content, original=saved, create=False)


def _theme_guard_snippet_content(slug: str, checkout_start_url: str, app_proxy_checkout_url: str = '') -> str:
    guard_js = build_sync_guard_inline_js(slug, checkout_start_url, app_proxy_checkout_url)
    return (
        f'{{% comment %}} {THEME_BRIDGE_MARKER} guard {{% endcomment %}}\n'
        f'<script>{guard_js}</script>\n'
    )


def _theme_bridge_snippet_content(script_src: str) -> str:
    return (
        f'{{% comment %}} {THEME_BRIDGE_MARKER} bridge {{% endcomment %}}\n'
        f'<script defer src="{script_src}"></script>\n'
    )


def _inject_before_body_close(content: str, injection: str, *, marker_token: str = THEME_BRIDGE_MARKER) -> str:
    text = content or ''
    token = (marker_token or THEME_BRIDGE_MARKER).strip()
    if token in text:
        return text
    marker = injection.strip()
    lower = text.lower()
    idx = lower.rfind('</body>')
    if idx >= 0:
        return text[:idx] + marker + '\n' + text[idx:]
    return text.rstrip() + '\n' + marker + '\n'


def _inject_before_head_close(content: str, injection: str, *, marker_token: str = 'zf-checkout-guard') -> str:
    text = content or ''
    token = (marker_token or 'zf-checkout-guard').strip()
    if token in text or THEME_GUARD_RENDER in text:
        return text
    marker = injection.strip()
    lower = text.lower()
    idx = lower.rfind('</head>')
    if idx >= 0:
        return text[:idx] + marker + '\n' + text[idx:]
    return text


def _strip_theme_checkout_bridge(content: str) -> str:
    text = content or ''
    for snippet in ('zf-checkout-guard', 'zf-checkout-bridge'):
        text = re.sub(
            r'\s*\{%\s*render\s+[\'"]' + re.escape(snippet) + r'[\'"]\s*%\}\s*',
            '\n',
            text,
            flags=re.IGNORECASE,
        )
    text = re.sub(
        r'\s*\{%\s*comment\s*%\}\s*' + re.escape(THEME_BRIDGE_MARKER) + r'\s+(?:guard|bridge)\s*\{%\s*endcomment\s*%\}\s*<script\b[\s\S]*?</script>\s*',
        '\n',
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r'\s*<!--\s*' + re.escape(THEME_BRIDGE_MARKER) + r'[\s\S]*?-->\s*<script\b[\s\S]*?</script>\s*(?:<script\b[\s\S]*?</script>\s*)?',
        '\n',
        text,
        flags=re.IGNORECASE,
    )
    return re.sub(r'\n{3,}', '\n\n', text)


def _layout_doc_targets() -> list[tuple[str, str]]:
    return [
        ('layout', 'theme.liquid'),
        ('layout', 'checkout.liquid'),
        ('layout', 'cart.liquid'),
    ]


def _theme_layout_doc_targets(branch, theme_id: str) -> list[tuple[str, str]]:
    discovered = _theme_doc_targets_from_doctree(branch, theme_id)
    seen = set()
    out = []
    for target in discovered + _layout_doc_targets():
        if target in seen:
            continue
        seen.add(target)
        out.append(target)
    return out


def unpatch_theme_checkout_bridge(branch) -> tuple[bool, str]:
    """Remove theme-level checkout guard/bridge created by one-click binding."""
    if branch.branch_type != 'shoplazza' or not branch_api_ready(branch):
        return False, '主题清理跳过'
    theme_id = _get_default_theme_id(branch)
    if not theme_id:
        return False, '主题清理跳过：未找到默认主题'
    restored, restore_errors = restore_theme_backup(branch, theme_id)
    if restored:
        detail = f'主题已按本地备份恢复（{restored} 个文件）'
        if restore_errors:
            detail += f'；部分恢复失败：{"; ".join(restore_errors[:3])}'
        return True, detail
    cleaned_layouts = 0
    for doc_type, location in _theme_layout_doc_targets(branch, theme_id):
        try:
            content = _get_theme_file(branch, theme_id, doc_type, location)
        except ValueError:
            continue
        updated = _strip_theme_checkout_bridge(content)
        if updated != (content or ''):
            try:
                _save_theme_file(branch, theme_id, doc_type, location, updated, create=False)
                cleaned_layouts += 1
            except ValueError:
                continue
    cleaned_snippets = 0
    for snippet in (THEME_GUARD_SNIPPET, THEME_BRIDGE_SNIPPET):
        try:
            content = _get_theme_file(branch, theme_id, 'snippets', snippet)
        except ValueError:
            continue
        if content:
            try:
                _save_theme_file(
                    branch,
                    theme_id,
                    'snippets',
                    snippet,
                    f'{{% comment %}} {THEME_BRIDGE_MARKER} removed {{% endcomment %}}\n',
                    create=False,
                )
                cleaned_snippets += 1
            except ValueError:
                continue
    if cleaned_layouts or cleaned_snippets:
        return True, f'主题加固已清理（layout {cleaned_layouts} 个，snippet {cleaned_snippets} 个）'
    return True, '未发现主题加固残留'


def patch_theme_checkout_bridge(branch, script_src: str, checkout_start_url: str) -> tuple[bool, str]:
    """在店匠主题 layout 注入脚本 + checkout 页兜底（需主题写权限）。"""
    if branch.branch_type != 'shoplazza':
        return False, '该分部不是店匠类型'
    if not branch_api_ready(branch):
        return False, '请先配置店匠 Token'
    theme_id = _get_default_theme_id(branch)
    if not theme_id:
        return False, '未找到默认主题'

    guard_body = _theme_guard_snippet_content(
        branch.slug, checkout_start_url, storefront_app_proxy_checkout_url(branch),
    )
    bridge_body = _theme_bridge_snippet_content(script_src)
    try:
        _ensure_theme_snippet(branch, theme_id, THEME_GUARD_SNIPPET, guard_body)
        _ensure_theme_snippet(branch, theme_id, THEME_BRIDGE_SNIPPET, bridge_body)
    except ValueError as e:
        return False, f'主题 snippet 写入失败: {e}'

    patched = 0
    skipped = 0
    head_patched = False
    layout_errors = []
    checked_layouts = []
    for doc_type, location in _theme_layout_doc_targets(branch, theme_id):
        checked_layouts.append(f'{doc_type}/{location}')
        try:
            content, save_location = _get_theme_file_with_location(branch, theme_id, doc_type, location)
        except ValueError as exc:
            layout_errors.append(f'{doc_type}/{location}: {str(exc)[:140]}')
            continue
        if not content:
            layout_errors.append(f'{doc_type}/{location}: empty content')
            continue
        if not _looks_like_theme_source(doc_type, content):
            layout_errors.append(f'{doc_type}/{location}: invalid theme source preview={content[:40]!r}')
            continue
        updated = content
        changed = False
        if (location or '').endswith('theme.liquid') or (save_location or '').endswith('theme.liquid'):
            head_updated = _inject_before_head_close(updated, THEME_GUARD_RENDER)
            if head_updated != updated:
                updated = head_updated
                changed = True
                head_patched = True
        has_bridge = (THEME_BRIDGE_RENDER in updated) or ("zf-checkout-bridge" in updated)
        if not has_bridge:
            body_updated = _inject_before_body_close(updated, THEME_BRIDGE_RENDER, marker_token=THEME_BRIDGE_RENDER)
            if body_updated != updated:
                updated = body_updated
                changed = True
        if changed:
            try:
                _save_theme_file_with_backup(branch, theme_id, doc_type, save_location, updated, original=content, create=False)
                patched += 1
            except ValueError as exc:
                layout_errors.append(f'{doc_type}/{location}: save failed {str(exc)[:140]}')
                continue
        elif has_bridge or THEME_GUARD_RENDER in content or 'zf-checkout-guard' in content:
            skipped += 1

    if patched == 0 and skipped == 0:
        # Fallback: inject guard+bridge directly into theme.liquid if layouts were unreachable.
        try:
            content, save_location = _get_theme_file_with_location(branch, theme_id, 'layout', 'theme.liquid')
            if content:
                if not _looks_like_theme_source('layout', content):
                    return False, f'主题 layout 内容异常，拒绝写入: {content[:80]!r}'
                updated = _inject_before_head_close(content, guard_body, marker_token='zf-checkout-guard')
                if THEME_BRIDGE_MARKER not in updated:
                    updated = _inject_before_body_close(updated, bridge_body)
                if updated != content:
                    _save_theme_file_with_backup(
                        branch,
                        theme_id,
                        'layout',
                        save_location,
                        updated,
                        original=content,
                        create=False,
                    )
                    patched = 1
                    head_patched = True
        except ValueError as e:
            return False, f'主题 layout 未找到或不可写: {e}'

    try:
        _management_api_request(branch, 'PATCH', f'/themes/{theme_id}/publish', json={})
    except ValueError:
        pass

    if patched or skipped:
        head_note = '，head guard 已注入' if head_patched else ''
        return True, f'主题已加固（更新 {patched} 个 layout，跳过 {skipped} 个已存在{head_note}）'
    detail = '; '.join(layout_errors[:5]) or f'checked={checked_layouts}'
    return False, f'未能写入任何主题 layout（已检查 {len(checked_layouts)} 个目标：{detail}）'


def bind_checkout_integration(branch, script_src: str, checkout_start_url: str) -> tuple[bool, str]:
    """Script Tag + theme hardening + App Proxy, all-or-nothing."""
    ok, script_msg = bind_checkout_script(branch, script_src)
    if not ok:
        return False, script_msg
    try:
        theme_ok, theme_msg = patch_theme_checkout_bridge(branch, script_src, checkout_start_url)
    except ValueError as e:
        theme_ok, theme_msg = False, f'主题加固失败: {e}'
    if not theme_ok:
        try:
            unbind_checkout_script(branch)
        except Exception:
            branch.shoplazza_script_status = 'error'
        return False, f'绑定失败：必须同时完成 Script Tag、主题加固、App Proxy。{script_msg}；{theme_msg}；已回滚脚本绑定'

    try:
        parsed = urlparse(checkout_start_url or '')
        if parsed.scheme and parsed.netloc:
            proxy_url = f'{parsed.scheme}://{parsed.netloc}/api/v1/shoplazza/app-proxy/{branch.slug}/go'
            proxy_ok, proxy_msg = bind_app_proxy(branch, proxy_url)
        else:
            proxy_ok, proxy_msg = False, 'App Proxy 失败: checkout_start_url 无效'
    except ValueError as e:
        proxy_ok, proxy_msg = False, f'App Proxy 失败: {e}'
    if not proxy_ok:
        try:
            unbind_checkout_script(branch)
        except Exception:
            branch.shoplazza_script_status = 'error'
        return False, f'绑定失败：必须同时完成 Script Tag、主题加固、App Proxy。{script_msg}；{theme_msg}；{proxy_msg}；已回滚脚本/主题绑定'
    verified, verify_msg = verify_checkout_integration(branch, script_src)
    if not verified:
        try:
            unbind_checkout_script(branch)
        except Exception:
            branch.shoplazza_script_status = 'error'
        return False, f'绑定失败：写入后验收未通过。{script_msg}；{theme_msg}；{proxy_msg}；{verify_msg}；已回滚绑定'
    branch.shoplazza_script_status = 'bound'
    return True, f'{script_msg}；{theme_msg}；{proxy_msg}；{verify_msg}'


def verify_checkout_integration(branch, script_src: str = '') -> tuple[bool, str]:
    """Read back Shoplazza resources to prove the storefront integration is live."""
    if not branch_api_ready(branch):
        return False, '验收失败：店匠 API 未配置'
    script_ok = False
    try:
        if branch.shoplazza_script_tag_id:
            tag = get_script_tag(branch, branch.shoplazza_script_tag_id)
            tag_src = _script_tag_src(tag)
            tag_id = _script_tag_id(tag)
            if tag and (
                tag_id == branch.shoplazza_script_tag_id
                or (script_src and tag_src == script_src)
                or '/shoplazza-cart.js' in tag_src
            ):
                script_ok = True
        if not script_ok:
            for tag in list_script_tags(branch):
                tag_src = _script_tag_src(tag)
                tag_id = _script_tag_id(tag)
                if (
                    (script_src and tag_src == script_src)
                    or (branch.shoplazza_script_tag_id and tag_id == branch.shoplazza_script_tag_id)
                    or (SCRIPT_EVENT_TYPE and tag.get('event_type') == SCRIPT_EVENT_TYPE)
                    or '/shoplazza-cart.js' in tag_src
                ):
                    script_ok = True
                    break
    except ValueError as exc:
        return False, f'Script Tag 验收失败：{exc}'
    if not script_ok:
        return False, 'Script Tag 验收失败：未读到已绑定脚本'

    try:
        theme_id = _get_default_theme_id(branch)
        if not theme_id:
            return False, '主题验收失败：未找到 theme_id'
        guard = _get_theme_file(branch, theme_id, 'snippets', THEME_GUARD_SNIPPET)
        bridge = _get_theme_file(branch, theme_id, 'snippets', THEME_BRIDGE_SNIPPET)
    except ValueError as exc:
        return False, f'主题验收失败：{exc}'
    if THEME_BRIDGE_MARKER not in guard or 'zfShoplazzaGuard' not in guard:
        preview = (guard or '')[:80]
        return False, f'主题验收失败：guard snippet 未包含收银拦截代码（读回预览：{preview!r}）'
    if THEME_BRIDGE_MARKER not in bridge or 'shoplazza-cart.js' not in bridge:
        preview = (bridge or '')[:80]
        return False, f'主题验收失败：bridge snippet 未包含脚本引用（读回预览：{preview!r}）'

    layout_has_render = False
    for doc_type, location in _theme_layout_doc_targets(branch, theme_id):
        try:
            content = _get_theme_file(branch, theme_id, doc_type, location)
        except ValueError:
            continue
        if THEME_GUARD_RENDER in content or THEME_BRIDGE_RENDER in content or THEME_BRIDGE_MARKER in content:
            layout_has_render = True
            break
    if not layout_has_render:
        return False, '主题验收失败：layout 未引用 guard/bridge'

    proxy_ok = False
    expected_proxy_path = _branch_app_proxy_path(branch)
    try:
        proxies_to_check = []
        if branch.shoplazza_app_proxy_id:
            direct_proxy = get_app_proxy(branch, branch.shoplazza_app_proxy_id)
            if direct_proxy:
                proxies_to_check.append(direct_proxy)
        proxies_to_check.extend(list_app_proxies(branch))
        for proxy in proxies_to_check:
            rid = _app_proxy_id(proxy)
            proxy_url = _app_proxy_url(proxy)
            if (
                (branch.shoplazza_app_proxy_id and rid == branch.shoplazza_app_proxy_id)
                or _app_proxy_matches(proxy, expected_proxy_path)
                or f'/app-proxy/{branch.slug}/go' in proxy_url
            ):
                proxy_ok = True
                break
    except ValueError as exc:
        return False, f'App Proxy 验收失败：{exc}'
    if not proxy_ok:
        return False, f'App Proxy 验收失败：未读到 /apps/{expected_proxy_path} 规则'
    return True, '绑定验收通过'


def _extract_app_proxies(data: dict) -> list[dict]:
    out = []

    def visit(node):
        if isinstance(node, list):
            for child in node:
                visit(child)
            return
        if not isinstance(node, dict):
            return
        proxy = node.get('app_proxy')
        if isinstance(proxy, dict):
            out.append(proxy)
        if any(key in node for key in ('real_path', 'proxy_url', 'path', 'id', 'app_proxy_id')):
            out.append(node)
        for key in ('app_proxies', 'data', 'items', 'list', 'records'):
            visit(node.get(key))

    visit(data)
    deduped = []
    seen = set()
    for item in out:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def _app_proxy_id(proxy: dict) -> str:
    if not isinstance(proxy, dict):
        return ''
    return str(proxy.get('id') or proxy.get('app_proxy_id') or proxy.get('proxy_id') or proxy.get('uuid') or '').strip()


def _normalize_app_proxy_path(value: str) -> str:
    text = str(value or '').strip().strip('/')
    if text.startswith('apps/'):
        text = text.split('/', 1)[1]
    return text.strip('/')


def _safe_app_proxy_slug(slug: str) -> str:
    safe = re.sub(r'[^a-z0-9-]+', '-', (slug or '').strip().lower()).strip('-')
    return safe[:50] or 'branch'


def _branch_app_proxy_path(branch) -> str:
    configured = _normalize_app_proxy_path(getattr(branch, 'shoplazza_app_proxy_path', '') or '')
    return configured or APP_PROXY_REAL_PATH


def _branch_fallback_app_proxy_path(branch) -> str:
    return f'{APP_PROXY_REAL_PATH}-{_safe_app_proxy_slug(getattr(branch, "slug", "") or "")}'


def _app_proxy_real_path(proxy: dict) -> str:
    if not isinstance(proxy, dict):
        return ''
    return _normalize_app_proxy_path(
        proxy.get('real_path')
        or proxy.get('path')
        or proxy.get('sub_path')
        or proxy.get('prefix')
        or proxy.get('handle')
        or ''
    )


def _app_proxy_url(proxy: dict) -> str:
    if not isinstance(proxy, dict):
        return ''
    return str(
        proxy.get('proxy_url')
        or proxy.get('target_url')
        or proxy.get('url')
        or proxy.get('forward_url')
        or proxy.get('destination')
        or ''
    ).strip()


def _app_proxy_matches(proxy: dict, path_key: str, proxy_url: str = '') -> bool:
    rp = _app_proxy_real_path(proxy)
    purl = _app_proxy_url(proxy)
    normalized_path = _normalize_app_proxy_path(path_key)
    return (
        rp == normalized_path
        or f'/apps/{normalized_path}' in str(proxy)
        or normalized_path in purl
        or (proxy_url and purl == proxy_url)
        or (proxy_url and proxy_url in str(proxy))
    )


def list_app_proxies(branch) -> list[dict]:
    if not branch_api_ready(branch):
        return []
    proxies = []
    for path in ('/app-proxies', '/app-proxies?limit=250'):
        try:
            proxies.extend(_extract_app_proxies(_management_api_get(branch, path)))
        except ValueError:
            continue
    deduped = []
    seen = set()
    for proxy in proxies:
        key = _app_proxy_id(proxy) or json.dumps(proxy, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(proxy)
    return deduped


def get_app_proxy(branch, proxy_id: str) -> dict:
    pid = (proxy_id or '').strip()
    if not pid or not branch_api_ready(branch):
        return {}
    for path in (f'/app-proxies/{pid}',):
        try:
            proxies = _extract_app_proxies(_management_api_get(branch, path))
            if proxies:
                return proxies[0]
        except ValueError:
            continue
    return {}


def delete_app_proxy(branch, proxy_id: str):
    pid = (proxy_id or '').strip()
    if not pid:
        return
    _management_api_request(branch, 'DELETE', f'/app-proxies/{pid}')


def bind_app_proxy(branch, proxy_url: str, real_path: str = APP_PROXY_REAL_PATH) -> tuple[bool, str]:
    """绑定店匠 App Proxy：store.com/apps/zf-checkout → 我们的 proxy_url。"""
    if branch.branch_type != 'shoplazza':
        return False, '该分部不是店匠类型'
    if not branch_api_ready(branch):
        return False, '请先配置店匠 Token'
    parsed = urlparse(proxy_url or '')
    if parsed.scheme != 'https' or parsed.hostname in ('127.0.0.1', 'localhost'):
        return False, 'App Proxy 目标必须是公网 HTTPS'

    path_key = (real_path or APP_PROXY_REAL_PATH).strip().strip('/') or APP_PROXY_REAL_PATH
    deleted = 0

    def delete_matching_existing() -> int:
        removed = 0
        for proxy in list_app_proxies(branch):
            rid = _app_proxy_id(proxy)
            if rid and _app_proxy_matches(proxy, path_key, proxy_url):
                try:
                    delete_app_proxy(branch, rid)
                    removed += 1
                except ValueError:
                    pass
        return removed

    deleted += delete_matching_existing()

    def create_proxy_for_path(target_path: str):
        return _management_api_request(
            branch,
            'POST',
            '/app-proxies',
            json={'real_path': target_path, 'proxy_url': proxy_url},
        )

    def persist_proxy(data, target_path: str):
        proxy = data.get('app_proxy') or data.get('data') or data
        proxy_id = ''
        if isinstance(proxy, dict):
            proxy_id = str(proxy.get('id') or proxy.get('app_proxy_id') or proxy.get('proxy_id') or '')
        branch.shoplazza_app_proxy_id = proxy_id or branch.shoplazza_app_proxy_id
        branch.shoplazza_app_proxy_path = target_path

    try:
        data = create_proxy_for_path(path_key)
    except ValueError as exc:
        text = str(exc).lower()
        if 'real path has existed' not in text and 'real_path has existed' not in text and 'already exists' not in text:
            raise
        deleted += delete_matching_existing()
        try:
            data = create_proxy_for_path(path_key)
        except ValueError as retry_exc:
            retry_text = str(retry_exc).lower()
            if 'real path has existed' not in retry_text and 'real_path has existed' not in retry_text and 'already exists' not in retry_text:
                raise
            for proxy in list_app_proxies(branch):
                if not _app_proxy_matches(proxy, path_key, proxy_url):
                    continue
                existing_url = _app_proxy_url(proxy)
                existing_id = _app_proxy_id(proxy)
                if existing_url == proxy_url or f'/app-proxy/{branch.slug}/go' in existing_url:
                    branch.shoplazza_app_proxy_id = existing_id or branch.shoplazza_app_proxy_id
                    branch.shoplazza_app_proxy_path = path_key
                    return True, f'已复用现有 App Proxy /apps/{path_key}'
            fallback_path = _branch_fallback_app_proxy_path(branch)
            if path_key != fallback_path:
                try:
                    data = create_proxy_for_path(fallback_path)
                    persist_proxy(data, fallback_path)
                    return True, f'已绑定 App Proxy /apps/{fallback_path}（主路径 /apps/{path_key} 已被店匠隐藏规则占用）'
                except ValueError as fallback_exc:
                    return False, f'App Proxy 失败: /apps/{path_key} 已存在且不可读；备用 /apps/{fallback_path} 创建失败: {fallback_exc}'
            return False, f'App Proxy 失败: /apps/{path_key} 已存在，但未能读取到可删除或可复用的规则；请在店匠 App Proxy 删除旧规则后重试'
    persist_proxy(data, path_key)
    note = f'已绑定 App Proxy /apps/{path_key}'
    if deleted:
        note += f'（清理 {deleted} 个旧规则）'
    return True, note

def unbind_app_proxy(branch) -> tuple[bool, str]:
    if not branch_api_ready(branch):
        branch.shoplazza_app_proxy_id = None
        branch.shoplazza_app_proxy_path = None
        return True, '本地 App Proxy 状态已清除'
    deleted = 0
    if branch.shoplazza_app_proxy_id:
        try:
            delete_app_proxy(branch, branch.shoplazza_app_proxy_id)
            deleted += 1
        except ValueError:
            pass
    path_key = _branch_app_proxy_path(branch)
    for proxy in list_app_proxies(branch):
        rid = _app_proxy_id(proxy)
        if rid and (_app_proxy_matches(proxy, path_key) or _app_proxy_matches(proxy, APP_PROXY_REAL_PATH)):
            try:
                delete_app_proxy(branch, rid)
                deleted += 1
            except ValueError:
                pass
    branch.shoplazza_app_proxy_id = None
    branch.shoplazza_app_proxy_path = None
    return True, f'已删除 App Proxy{(" " + str(deleted) + " 条") if deleted else ""}'


def verify_app_proxy_request(branch, args) -> bool:
    """Best-effort 校验 App Proxy 请求来源（店匠私有 App 无统一 HMAC 文档）。"""
    if not branch or branch.branch_type != 'shoplazza':
        return False
    expected = normalize_store_host(branch.shoplazza_store_host or '')
    if not expected:
        return True
    shop_keys = ('shop', 'shop_domain', 'store_domain', 'Shoplazza-Shop-Domain', 'domain')
    for key in shop_keys:
        raw = args.get(key)
        if not raw:
            continue
        shop = normalize_store_host(str(raw))
        if shop and shop != expected:
            return False
    ts = args.get('timestamp') or args.get('t')
    if ts:
        try:
            import time
            if abs(int(ts) - time.time()) > 900:
                return False
        except (TypeError, ValueError):
            pass
    return True


def storefront_app_proxy_checkout_url(branch) -> str:
    """店匠店铺同源 checkout 入口（默认禁用，避免未生效 proxy 把买家送到店铺 404）。"""
    enabled = os.environ.get('SHOPLAZZA_APP_PROXY_PRIMARY', '').strip().lower()
    if enabled not in ('1', 'true', 'yes', 'on'):
        return ''
    if not getattr(branch, 'shoplazza_app_proxy_id', None):
        return ''
    host = normalize_store_host(getattr(branch, 'shoplazza_store_host', '') or '')
    if not validate_store_host(host):
        return ''
    return f'https://{host}/apps/{_branch_app_proxy_path(branch)}'


def unbind_checkout_script(branch) -> tuple[bool, str]:
    """删除店匠 Script Tag、App Proxy 并标记为未绑定。"""
    if branch.branch_type != 'shoplazza':
        return False, '该分部不是店匠类型'
    if not branch_api_ready(branch):
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_script_tag_id = None
        branch.shoplazza_script_bound_at = None
        branch.shoplazza_app_proxy_id = None
        return True, '本地绑定状态已清除'

    deleted = 0
    if branch.shoplazza_script_tag_id:
        delete_script_tag(branch, branch.shoplazza_script_tag_id)
        deleted += 1
    try:
        for tag in list_script_tags(branch):
            tag_id = _script_tag_id(tag)
            if tag_id:
                delete_script_tag(branch, tag_id)
                deleted += 1
    except ValueError:
        pass
    proxy_msg = ''
    try:
        _, proxy_msg = unbind_app_proxy(branch)
    except ValueError:
        branch.shoplazza_app_proxy_id = None
    theme_msg = ''
    try:
        _, theme_msg = unpatch_theme_checkout_bridge(branch)
    except ValueError as exc:
        theme_msg = f'主题加固清理失败：{str(exc)[:180]}；请在店匠主题/Custom Code App 手动删除 zf-headless-checkout 代码'
    branch.shoplazza_script_status = 'unbound'
    branch.shoplazza_script_tag_id = None
    branch.shoplazza_script_bound_at = None
    detail = f'已取消绑定{("，删除 " + str(deleted) + " 个脚本") if deleted else ""}'
    if proxy_msg:
        detail += f'；{proxy_msg}'
    if theme_msg:
        detail += f'；{theme_msg}'
    detail += '；若曾手动粘贴 Custom Code App 兜底代码，请在店匠后台同步删除'
    return True, detail


def _as_cents(value) -> int:
    if value is None or value == '':
        return 0
    try:
        raw = str(value).strip()
        number = float(raw)
        # Some Shoplazza responses use decimal prices ("12.99"), while others
        # expose integer minor units (1299). Avoid multiplying cents twice.
        if '.' not in raw and number > 1000:
            return int(round(number))
        return int(round(number * 100))
    except (TypeError, ValueError):
        return 0


def _as_minor_units(value) -> int:
    """Parse Cart API monetary fields, where integer strings are minor units."""
    if value is None or value == '':
        return 0
    try:
        raw = str(value).strip()
        number = float(raw)
        if '.' in raw:
            return int(round(number * 100))
        return int(round(number))
    except (TypeError, ValueError):
        return 0


def _first_cents(*values) -> int:
    for value in values:
        cents = _as_cents(value)
        if cents > 0:
            return cents
    return 0


def _first_minor_units(*values) -> int:
    for value in values:
        cents = _as_minor_units(value)
        if cents > 0:
            return cents
    return 0


def _first_snapshot_cents(source: dict, *keys) -> int:
    if not isinstance(source, dict):
        return 0
    for key in keys:
        cents = _as_minor_units(source.get(key))
        if cents > 0:
            return cents
    return 0


def _extract_cart_snapshot_root(raw) -> dict:
    if not isinstance(raw, dict):
        return {}
    data = raw.get('data') if isinstance(raw.get('data'), dict) else {}
    for node in (
        raw.get('cart'),
        data.get('cart'),
        data,
        raw,
    ):
        if isinstance(node, dict) and node:
            return node
    return raw


def normalize_cart_snapshot(raw) -> dict:
    """Normalize Shoplazza cart-level totals into one pricing snapshot.

    Product API verifies identity and catalog prices; this snapshot is the
    authority for cart/volume/threshold discounts that only exist in the cart.
    """
    root = _extract_cart_snapshot_root(raw)
    if not root:
        return {}
    currency = str(
        root.get('currency') or root.get('currency_code') or root.get('currencyCode') or root.get('presentment_currency') or ''
    ).upper()[:3]
    subtotal_cents = _first_snapshot_cents(
        root,
        'subtotal_cents', 'total_cents',
        'total_price', 'totalPrice', 'final_total_price', 'finalTotalPrice',
        'final_total', 'finalTotal', 'total', 'amount_due',
    )
    original_subtotal_cents = _first_snapshot_cents(
        root,
        'original_subtotal_cents',
        'original_total_price', 'originalTotalPrice', 'items_subtotal_price', 'itemsSubtotalPrice',
        'line_items_subtotal_price', 'lineItemsSubtotalPrice', 'subtotal_price', 'subtotalPrice',
        'subtotal', 'sub_total', 'subTotal',
    )
    total_discount_cents = _first_snapshot_cents(
        root,
        'total_discount_cents',
        'total_discount', 'totalDiscount', 'discount_total', 'discountTotal',
        'total_discounts', 'totalDiscounts', 'discount_amount', 'discountAmount',
    )
    if subtotal_cents <= 0:
        subtotal_cents = _first_snapshot_cents(root, 'subtotal_price', 'subtotalPrice', 'subtotal', 'sub_total', 'subTotal')
    if original_subtotal_cents <= 0 and subtotal_cents > 0 and total_discount_cents > 0:
        original_subtotal_cents = subtotal_cents + total_discount_cents
    if original_subtotal_cents > 0 and subtotal_cents > 0:
        total_discount_cents = max(total_discount_cents, original_subtotal_cents - subtotal_cents)

    discount_labels = []
    if isinstance(root.get('discount_labels'), list):
        discount_labels.extend(_clean_display_name(x, 100) for x in root.get('discount_labels')[:20] if _clean_display_name(x, 100))
    for key in ('discounts', 'discount_applications', 'discountApplications', 'automatic_discounts', 'automaticDiscounts'):
        rows = root.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows[:20]:
            if not isinstance(row, dict):
                continue
            label = _clean_display_name(row.get('title') or row.get('name') or row.get('code') or row.get('label') or '', 100)
            if label and label not in discount_labels:
                discount_labels.append(label)

    out = {
        'currency': currency if re.match(r'^[A-Z]{3}$', currency or '') else '',
        'subtotal_cents': max(0, subtotal_cents),
        'original_subtotal_cents': max(0, original_subtotal_cents),
        'total_discount_cents': max(0, total_discount_cents),
        'discount_labels': discount_labels,
    }
    return {k: v for k, v in out.items() if v not in ('', [], 0)}


def _first_image(product: dict, variant: dict | None = None) -> str:
    """尽量从 variant/product 中提取商品图 URL，兼容不同 OpenAPI 返回形状。"""
    for src in (
        variant.get('image_src') if variant else None,
        variant.get('image_url') if variant else None,
        variant.get('image') if variant else None,
    ):
        if isinstance(src, str) and src:
            return src
        if isinstance(src, dict) and src.get('src'):
            return src['src']

    images = product.get('images') or product.get('image') or []
    if isinstance(images, dict):
        images = [images]
    for img in images:
        if isinstance(img, dict):
            src = img.get('src') or img.get('url') or img.get('image_url')
            if src:
                return src
        elif isinstance(img, str) and img:
            return img
    return ''


def _variant_label(variant: dict) -> str:
    parts = []
    for key in ('title', 'option1', 'option2', 'option3', 'sku'):
        val = variant.get(key)
        if val and str(val).lower() not in ('default title', 'default'):
            parts.append(str(val))
    # 去重但保持顺序
    seen = set()
    return ' / '.join(p for p in parts if not (p in seen or seen.add(p)))


def _extract_product(data: dict) -> dict:
    product = data.get('product') or data.get('data') or data
    if not isinstance(product, dict):
        raise ValueError('Shoplazza product response is not usable')
    return product


def _product_by_handle(branch, handle: str) -> dict:
    h = (handle or '').strip().strip('/')
    if not h:
        raise ValueError('product_id or product handle is required to verify Shoplazza price')
    data = _api_get(branch, f'/products?handle={h}')
    products = data.get('products') or data.get('data') or []
    if not isinstance(products, list):
        products = []
    product = next((p for p in products if str(p.get('handle') or '') == h), None)
    if not product:
        raise ValueError(f'Shoplazza product not found for handle {h}')
    return product


def fetch_cart_summary(branch, cart_items: list[dict], cart_snapshot: dict | None = None) -> dict:
    """按 product_id/variant_id 从店匠读取权威商品名、图片和价格。

    前端传来的价格不参与计算；若缺 product_id，无法安全读取 variant 价格。
    """
    if not branch_api_ready(branch):
        raise ValueError('Shoplazza API is not configured for this branch')

    result_items = []
    line_subtotal_cents = 0
    currency = 'USD'
    snapshot = normalize_cart_snapshot(cart_snapshot or {})
    snapshot_has_totals = bool(snapshot.get('subtotal_cents'))
    for raw in cart_items[:50]:
        product_id = str(raw.get('product_id') or raw.get('productId') or '').strip()
        product_handle = str(raw.get('product_handle') or raw.get('handle') or raw.get('productHandle') or '').strip()
        variant_id = str(raw.get('variant_id') or raw.get('variantId') or '').strip()
        raw_currency = str(raw.get('currency') or raw.get('currency_code') or '').strip().upper()
        if re.match(r'^[A-Z]{3}$', raw_currency):
            currency = raw_currency
        if not variant_id:
            raise ValueError('Official cart variant_id is required')
        try:
            qty = max(1, min(100000, int(raw.get('qty') or raw.get('quantity') or 1)))
        except (TypeError, ValueError):
            qty = 1
        if product_id:
            product = _extract_product(_api_get(branch, f'/products/{product_id}'))
        else:
            product = _product_by_handle(branch, product_handle)
            product_id = str(product.get('id') or '')
        variants = product.get('variants') or []
        if not isinstance(variants, list):
            variants = []
        variant = None
        if variant_id:
            variant = next((v for v in variants if str(v.get('id')) == variant_id), None)
        if variant is None:
            raise ValueError(f'Variant {variant_id} not found for product {product_id}')

        price_cents = _first_cents(
            variant.get('price_sale'),
            variant.get('sale_price'),
            variant.get('selling_price'),
            variant.get('final_price'),
            variant.get('price'),
            product.get('price_sale'),
            product.get('sale_price'),
            product.get('price'),
        )
        compare_at_cents = _first_cents(
            variant.get('compare_at_price'),
            variant.get('compare_price'),
            variant.get('market_price'),
            variant.get('msrp'),
            variant.get('price'),
            product.get('compare_at_price'),
            product.get('market_price'),
            product.get('price'),
        )
        if compare_at_cents <= price_cents:
            compare_at_cents = 0
        current_price_line_cents = price_cents * qty
        catalog_original_line_cents = (compare_at_cents or price_cents) * qty
        cart_line_cents = _first_minor_units(
            raw.get('line_cents'),
            raw.get('lineCents'),
            raw.get('final_line_price'),
            raw.get('finalLinePrice'),
            raw.get('discounted_line_price'),
            raw.get('discountedLinePrice'),
        )
        cart_discounted_unit_cents = _first_minor_units(
            raw.get('discounted_price_cents'),
            raw.get('discountedPriceCents'),
            raw.get('discounted_price'),
            raw.get('discountedPrice'),
            raw.get('final_price_cents'),
            raw.get('finalPriceCents'),
            raw.get('final_price'),
            raw.get('finalPrice'),
        )
        if cart_line_cents <= 0 and cart_discounted_unit_cents > 0:
            cart_line_cents = cart_discounted_unit_cents * qty
        cart_original_line_cents = _first_minor_units(
            raw.get('original_line_cents'),
            raw.get('originalLineCents'),
            raw.get('original_line_price'),
            raw.get('originalLinePrice'),
            raw.get('line_price'),
            raw.get('linePrice'),
        )
        cart_discount_cents = _first_minor_units(
            raw.get('discount_cents'),
            raw.get('discountCents'),
            raw.get('total_discount'),
            raw.get('totalDiscount'),
        )
        has_cart_discount = cart_line_cents > 0 or cart_discount_cents > 0 or cart_discounted_unit_cents > 0
        if has_cart_discount and cart_original_line_cents <= 0:
            cart_original_line_cents = current_price_line_cents
        elif cart_original_line_cents <= 0 and snapshot_has_totals:
            cart_original_line_cents = current_price_line_cents
        elif cart_original_line_cents <= 0:
            cart_original_line_cents = catalog_original_line_cents
        if cart_line_cents <= 0 and cart_discount_cents > 0:
            cart_line_cents = max(0, cart_original_line_cents - cart_discount_cents)
        if cart_line_cents <= 0 and cart_original_line_cents > 0:
            cart_line_cents = cart_original_line_cents
        # Shoplazza Cart API is the only place where volume/cart discounts are
        # materialized. We still verify product + variant through OpenAPI, then
        # use the official cart line total when it is internally consistent.
        # For cart/volume discounts, the customer-facing "original" should be
        # the store cart's current price, not catalog compare-at MSRP.
        if cart_line_cents > 0 and cart_original_line_cents >= cart_line_cents:
            line_cents = cart_line_cents
            original_line_cents = cart_original_line_cents
        else:
            line_cents = current_price_line_cents
            original_line_cents = current_price_line_cents if snapshot_has_totals else catalog_original_line_cents
        discount_cents = max(0, original_line_cents - line_cents)
        line_subtotal_cents += line_cents
        result_items.append({
            'product_id': product_id,
            'variant_id': str(variant.get('id') or variant_id),
            'name': _clean_product_title(product.get('title') or product.get('name') or 'Selected item'),
            'variant': _variant_label(variant),
            'qty': qty,
            'price_cents': int(round(line_cents / max(1, qty))),
            'compare_at_price_cents': compare_at_cents,
            'line_cents': line_cents,
            'original_line_cents': original_line_cents,
            'discount_cents': discount_cents,
            'image': _first_image(product, variant),
        })

    subtotal_cents = int(snapshot.get('subtotal_cents') or 0) or line_subtotal_cents
    pre_snapshot_line_subtotal_cents = line_subtotal_cents
    if snapshot_has_totals and result_items and 0 < subtotal_cents < line_subtotal_cents:
        weights = [max(0, int(item.get('line_cents') or 0)) for item in result_items]
        weight_total = sum(weights)
        if weight_total > 0:
            allocated = []
            running = 0
            for idx, weight in enumerate(weights):
                if idx == len(weights) - 1:
                    line_total = max(0, subtotal_cents - running)
                else:
                    line_total = int(subtotal_cents * weight / weight_total)
                    running += line_total
                allocated.append(line_total)
            line_subtotal_cents = sum(allocated)
            for item, allocated_line_cents in zip(result_items, allocated):
                qty = max(1, int(item.get('qty') or 1))
                original_line_cents = max(int(item.get('original_line_cents') or 0), allocated_line_cents)
                item['line_cents'] = allocated_line_cents
                item['price_cents'] = int(round(allocated_line_cents / qty))
                item['original_line_cents'] = original_line_cents
                item['discount_cents'] = max(0, original_line_cents - allocated_line_cents)
                item['pricing_allocation'] = 'cart_snapshot_proportional'
    original_line_total_cents = sum(int(i.get('original_line_cents') or i.get('line_cents') or 0) for i in result_items)
    snapshot_original_cents = int(snapshot.get('original_subtotal_cents') or 0)
    snapshot_discount_cents = int(snapshot.get('total_discount_cents') or 0)
    if snapshot_original_cents <= 0 and snapshot_discount_cents > 0:
        snapshot_original_cents = subtotal_cents + snapshot_discount_cents
    if snapshot_has_totals and original_line_total_cents >= subtotal_cents:
        # Keep customer-facing summary math aligned with the item cards. Some
        # Shoplazza cart snapshots expose catalog/MSRP totals, while the cart
        # drawer displays current cart line price -> volume discount.
        original_subtotal_cents = original_line_total_cents
    else:
        original_subtotal_cents = max(snapshot_original_cents, subtotal_cents) if snapshot_has_totals else max(original_line_total_cents, subtotal_cents)
    if not result_items and snapshot_discount_cents > 0 and original_subtotal_cents < subtotal_cents + snapshot_discount_cents:
        original_subtotal_cents = subtotal_cents + snapshot_discount_cents
    total_discount_cents = max(0, original_subtotal_cents - subtotal_cents)
    cart_level_discount_cents = max(0, pre_snapshot_line_subtotal_cents - subtotal_cents) if snapshot.get('subtotal_cents') else 0
    if snapshot.get('currency'):
        currency = snapshot['currency']

    shipping = resolve_shipping(branch, subtotal_cents)
    shipping_cents = int(shipping.get('amount_cents') or 0)
    return {
        'items': result_items,
        'currency': currency,
        'subtotal_cents': subtotal_cents,
        'original_subtotal_cents': original_subtotal_cents,
        'total_discount_cents': total_discount_cents,
        'store_discount_cents': total_discount_cents or cart_level_discount_cents,
        'snapshot_discount_cents': snapshot_discount_cents,
        'store_discount_labels': snapshot.get('discount_labels') or [],
        'line_subtotal_cents': line_subtotal_cents,
        'pricing_source': 'shoplazza_cart_snapshot' if snapshot.get('subtotal_cents') else 'shoplazza_line_items',
        'shipping_label': shipping.get('label') or 'Shipping',
        'shipping_rules': shipping.get('rules') or [],
        'shipping_cents': shipping_cents,
        'total_cents': subtotal_cents + shipping_cents,
    }


def _money(cents: int) -> str:
    return f'{int(cents or 0) / 100:.2f}'


def shipping_rules(branch) -> list[dict]:
    raw = getattr(branch, 'shipping_rules_json', None) or ''
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    rules = []
    for item in data[:20]:
        if not isinstance(item, dict):
            continue
        try:
            min_subtotal = max(0, int(item.get('min_subtotal_cents') or 0))
            shipping = max(0, int(item.get('shipping_cents') or 0))
        except (TypeError, ValueError):
            continue
        rules.append({
            'min_subtotal_cents': min_subtotal,
            'shipping_cents': shipping,
            'label': _clean_display_name(item.get('label') or getattr(branch, 'shipping_label', None) or 'Standard Shipping', 100),
        })
    return sorted(rules, key=lambda r: r['min_subtotal_cents'])


def resolve_shipping(branch, subtotal_cents: int) -> dict:
    subtotal = max(0, int(subtotal_cents or 0))
    rules = shipping_rules(branch)
    selected = None
    for rule in rules:
        if subtotal >= int(rule.get('min_subtotal_cents') or 0):
            selected = rule
    if selected:
        return {
            'label': selected.get('label') or 'Shipping',
            'amount_cents': int(selected.get('shipping_cents') or 0),
            'rules': rules,
        }
    return {
        'label': getattr(branch, 'shipping_label', None) or 'Standard Shipping',
        'amount_cents': int(getattr(branch, 'shipping_fee_cents', 0) or 0),
        'rules': rules,
    }


def discount_rules(branch) -> list[dict]:
    raw = getattr(branch, 'discount_rules_json', None) or ''
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    rules = []
    for item in data[:50]:
        if not isinstance(item, dict):
            continue
        code = re.sub(r'\s+', '', str(item.get('code') or '')).upper()[:40]
        if not code:
            continue
        kind = str(item.get('type') or 'percent').strip().lower()
        if kind not in ('percent', 'fixed'):
            continue
        try:
            value = float(item.get('value') or 0)
            min_value = item.get('min_subtotal')
            min_cents = int(item.get('min_subtotal_cents') or 0) if min_value is None else int(round(float(min_value or 0) * 100))
            max_value = item.get('max_discount')
            max_cents = int(item.get('max_discount_cents') or 0) if max_value is None else int(round(float(max_value or 0) * 100))
        except (TypeError, ValueError):
            continue
        if value <= 0:
            continue
        rules.append({
            'code': code,
            'type': kind,
            'value': min(95.0, value) if kind == 'percent' else max(0, int(round(value * 100))),
            'min_subtotal_cents': max(0, min_cents),
            'max_discount_cents': max(0, max_cents),
            'label': _clean_display_name(item.get('label') or code, 100),
            'active': item.get('active') is not False,
        })
    return rules


def _discount_mode(branch) -> str:
    mode = str(getattr(branch, 'discount_source', None) or 'local').strip().lower()
    return mode if mode in DISCOUNT_SOURCE_MODES else 'local'


def _apply_discount_rule(branch, cart_summary: dict, rule: dict, normalized_code: str, source: str) -> dict:
    subtotal = max(0, int((cart_summary or {}).get('subtotal_cents') or 0))
    if subtotal < int(rule.get('min_subtotal_cents') or 0):
        raise ValueError('This discount code requires a higher cart subtotal')
    if rule.get('type') == 'percent':
        amount = int(round(subtotal * float(rule.get('value') or 0) / 100.0))
    else:
        amount = int(rule.get('value') or 0)
    if int(rule.get('max_discount_cents') or 0) > 0:
        amount = min(amount, int(rule.get('max_discount_cents') or 0))
    amount = min(max(0, amount), subtotal)
    if amount <= 0:
        raise ValueError('This discount code is not applicable to this cart')
    summary = dict(cart_summary or {})
    store_discount = int(summary.get('total_discount_cents') or 0)
    discounted_subtotal = max(0, subtotal - amount)
    shipping = resolve_shipping(branch, discounted_subtotal)
    summary['shipping_label'] = shipping.get('label') or summary.get('shipping_label') or 'Shipping'
    summary['shipping_rules'] = shipping.get('rules') or summary.get('shipping_rules') or []
    summary['shipping_cents'] = int(shipping.get('amount_cents') or 0)
    summary['discount_code'] = normalized_code
    summary['discount_source'] = source
    summary['checkout_discount_label'] = rule.get('label') or normalized_code
    summary['checkout_discount_cents'] = amount
    summary['total_discount_cents'] = store_discount + amount
    summary['total_cents'] = max(0, discounted_subtotal + int(summary.get('shipping_cents') or 0))
    return summary


def _apply_local_discount_code(branch, cart_summary: dict, normalized_code: str) -> dict:
    for rule in discount_rules(branch):
        if not rule.get('active') or rule.get('code') != normalized_code:
            continue
        return _apply_discount_rule(branch, cart_summary, rule, normalized_code, 'local')
    raise ValueError('Discount code is invalid or expired')


def _shoplazza_discount_lookup_paths(branch, code: str) -> list[tuple[str, dict | None]]:
    ver = normalize_api_version(getattr(branch, 'shoplazza_api_version', '') or DEFAULT_API_VERSION)
    encoded = quote(code, safe='')
    modern = [(f'/discounts/by-code/{encoded}', None)]
    legacy = [('/discount_codes/lookup', {'code': code})]
    return legacy + modern if ver.startswith('2022') else modern + legacy


def fetch_shoplazza_discount_code(branch, code: str) -> dict:
    if not branch_api_ready(branch):
        raise ValueError('Shoplazza API is not configured for discount lookup')
    last_error = None
    for path, params in _shoplazza_discount_lookup_paths(branch, code):
        try:
            return _api_get(branch, path) if params is None else _api_request(branch, 'GET', path, params=params)
        except (ValueError, requests.RequestException) as e:
            last_error = e
            if 'endpoint not found' not in str(e).lower():
                break
    raise ValueError(str(last_error or 'Shoplazza discount code lookup failed'))


def _find_discount_payload(data):
    if not isinstance(data, dict):
        return None
    for key in ('discount', 'discount_code', 'price_rule', 'rule'):
        node = data.get(key)
        if isinstance(node, dict):
            return node
    inner = data.get('data')
    if isinstance(inner, dict):
        found = _find_discount_payload(inner)
        if found:
            return found
        return inner
    return data


def _number_from_discount(node: dict, *keys):
    for key in keys:
        value = node.get(key)
        if value is None or value == '':
            continue
        try:
            return float(str(value).replace('%', '').replace(',', '').strip())
        except (TypeError, ValueError):
            continue
    return None


def _shoplazza_rule_from_payload(payload: dict, normalized_code: str) -> dict:
    node = _find_discount_payload(payload) or {}
    status = str(node.get('status') or node.get('state') or '').strip().lower()
    if status and status not in ('active', 'enabled', 'running', 'started', '1', 'true'):
        raise ValueError('Shoplazza discount code is not active')
    code_value = re.sub(r'\s+', '', str(node.get('code') or node.get('discount_code') or normalized_code)).upper()[:40]
    if code_value and code_value != normalized_code:
        raise ValueError('Shoplazza returned a different discount code')
    value_type = str(
        node.get('value_type') or node.get('discount_type') or node.get('type') or node.get('target_type') or ''
    ).lower()
    raw_value = _number_from_discount(node, 'value', 'discount_value', 'amount', 'discount_amount')
    if raw_value is None:
        raise ValueError('Shoplazza discount code exists, but its rule cannot be calculated safely')
    if 'percent' in value_type or (0 < raw_value <= 100 and str(node.get('value', '')).strip().endswith('%')):
        kind = 'percent'
        value = min(95.0, abs(raw_value))
    elif 'percentage' in value_type:
        kind = 'percent'
        value = min(95.0, abs(raw_value))
    else:
        kind = 'fixed'
        value = max(0, int(round(abs(raw_value) * 100)))
    min_value = _number_from_discount(node, 'min_subtotal', 'minimum_subtotal', 'prerequisite_subtotal_range')
    max_value = _number_from_discount(node, 'max_discount', 'maximum_discount_amount')
    return {
        'code': normalized_code,
        'type': kind,
        'value': value,
        'min_subtotal_cents': max(0, int(round((min_value or 0) * 100))),
        'max_discount_cents': max(0, int(round((max_value or 0) * 100))),
        'label': _clean_display_name(node.get('title') or node.get('name') or normalized_code, 100),
        'active': True,
    }


def _apply_shoplazza_discount_code(branch, cart_summary: dict, normalized_code: str) -> dict:
    payload = fetch_shoplazza_discount_code(branch, normalized_code)
    rule = _shoplazza_rule_from_payload(payload, normalized_code)
    return _apply_discount_rule(branch, cart_summary, rule, normalized_code, 'shoplazza')


def apply_discount_code(branch, cart_summary: dict, code: str) -> dict:
    normalized_code = re.sub(r'\s+', '', str(code or '')).upper()[:40]
    if not normalized_code:
        raise ValueError('Please enter a discount code')
    mode = _discount_mode(branch)
    if mode == 'local':
        return _apply_local_discount_code(branch, cart_summary, normalized_code)
    if mode == 'shoplazza':
        return _apply_shoplazza_discount_code(branch, cart_summary, normalized_code)
    try:
        return _apply_shoplazza_discount_code(branch, cart_summary, normalized_code)
    except Exception:
        return _apply_local_discount_code(branch, cart_summary, normalized_code)


def _address_from_payment_order(payment_order: dict) -> dict:
    shipping = payment_order.get('shipping') or {}
    addr = shipping.get('shipping_address') or {}
    holder = shipping.get('shipping_name') or {}
    full_name = (holder.get('full_name') or '').strip()
    names = full_name.split()
    last_name = holder.get('last_name') or (names[-1] if names else 'Customer')
    first_name = holder.get('first_name') or (' '.join(names[:-1]) if len(names) > 1 else last_name)
    country = addr.get('country') or 'US'
    address1 = addr.get('address1') or addr.get('address') or ''
    zip_code = addr.get('zip_code') or addr.get('zip') or ''
    return {
        'first_name': first_name or last_name,
        'last_name': last_name or first_name or 'Customer',
        'name': full_name or f'{first_name} {last_name}'.strip(),
        'email': shipping.get('email') or '',
        'phone': shipping.get('phone') or '',
        'country': country,
        'country_code': country,
        'province': addr.get('state') or '',
        'province_code': addr.get('state') or '',
        'city': addr.get('city') or '',
        'address': address1,
        'address1': address1,
        'zip': zip_code,
        'zip_code': zip_code,
    }


def _billing_address_from_payment_order(payment_order: dict, fallback: dict) -> dict:
    payment_data = payment_order.get('payment_method', {}).get('payment_data', {}) or {}
    billing = payment_data.get('billing_address') or {}
    holder = payment_data.get('card_holder_name') or {}
    full_name = (holder.get('full_name') or fallback.get('name') or '').strip()
    names = full_name.split()
    last_name = holder.get('last_name') or fallback.get('last_name') or (names[-1] if names else 'Customer')
    first_name = holder.get('first_name') or fallback.get('first_name') or (' '.join(names[:-1]) if len(names) > 1 else last_name)
    country = billing.get('country') or fallback.get('country') or 'US'
    address1 = billing.get('address1') or billing.get('address') or fallback.get('address1') or fallback.get('address') or ''
    zip_code = billing.get('zip_code') or billing.get('zip') or fallback.get('zip_code') or fallback.get('zip') or ''
    return {
        'first_name': first_name or last_name,
        'last_name': last_name or first_name or 'Customer',
        'name': full_name or f'{first_name} {last_name}'.strip(),
        'email': fallback.get('email') or '',
        'phone': fallback.get('phone') or '',
        'country': country,
        'country_code': country,
        'province': billing.get('state') or fallback.get('province') or '',
        'province_code': billing.get('state') or fallback.get('province_code') or '',
        'city': billing.get('city') or fallback.get('city') or '',
        'address': address1,
        'address1': address1,
        'zip': zip_code,
        'zip_code': zip_code,
    }


def _customer_from_payment_order(payment_order: dict, address: dict) -> dict:
    shipping = payment_order.get('shipping') or {}
    return {
        'first_name': address.get('first_name') or 'Customer',
        'last_name': address.get('last_name') or 'Customer',
        'name': address.get('name') or f"{address.get('first_name') or ''} {address.get('last_name') or ''}".strip(),
        'email': shipping.get('email') or address.get('email') or '',
        'phone': shipping.get('phone') or address.get('phone') or '',
    }


def _shoplazza_address_payload(address: dict, same_as_receiver: bool | None = None) -> dict:
    payload = {
        'first_name': address.get('first_name') or 'Customer',
        'last_name': address.get('last_name') or 'Customer',
        'name': address.get('name') or f"{address.get('first_name') or ''} {address.get('last_name') or ''}".strip(),
        'email': address.get('email') or '',
        'phone': address.get('phone') or '',
        'country': address.get('country') or address.get('country_code') or 'US',
        'country_code': address.get('country_code') or address.get('country') or 'US',
        'province': address.get('province') or '',
        'province_code': address.get('province_code') or address.get('province') or '',
        'city': address.get('city') or '',
        'address1': address.get('address1') or address.get('address') or '',
        'address2': address.get('address2') or '',
        'company': address.get('company') or '',
        'area': address.get('area') or '',
        'area_code': address.get('area_code') or '',
        'zip': address.get('zip') or address.get('zip_code') or '',
    }
    if same_as_receiver is not None:
        payload['same_as_receiver'] = bool(same_as_receiver)
    return payload


def _shoplazza_customer_payload(customer: dict) -> dict:
    return {
        'first_name': customer.get('first_name') or 'Customer',
        'last_name': customer.get('last_name') or 'Customer',
        'email': customer.get('email') or '',
        'phone': customer.get('phone') or '',
    }


def _extract_order_id(data: dict) -> str:
    order = data.get('order') or data.get('data') or data
    if isinstance(order, dict):
        return str(order.get('id') or order.get('order_id') or order.get('name') or order.get('order_number') or '')
    return ''


def _api_request_first_success(branch, method: str, path: str, payloads: list[dict]) -> tuple[dict, dict]:
    errors = []
    for payload in payloads:
        try:
            return _api_request(branch, method, path, json=payload), payload
        except ValueError as exc:
            errors.append(str(exc))
    raise ValueError('Shoplazza API rejected all payload formats: ' + ' | '.join(errors[-3:]))


def _shoplazza_order_line_items(cart_summary: dict, include_prices: bool = True, include_compat_fields: bool = True, branch=None) -> list[dict]:
    line_items = []
    shipping_label = cart_summary.get('shipping_label') or 'Standard Shipping'
    for item in (cart_summary.get('items') or []):
        qty = max(1, int(item.get('qty') or item.get('quantity') or 1))
        product_id = str(item.get('product_id') or '').strip()
        variant_id = str(item.get('variant_id') or '').strip()
        title = _clean_product_title(item.get('name') or item.get('title') or item.get('product_title'))
        image = (
            _public_image_url(item.get('image') or item.get('image_url') or item.get('product_image') or '')
            or _public_image_url(getattr(branch, 'branch_logo_url', '') if branch else '')
            or _public_image_url(getattr(branch, 'shoplazza_store_logo', '') if branch else '')
            or SHOPLAZZA_FALLBACK_IMAGE_URL
        )
        product_url = str(item.get('product_url') or item.get('url') or '').strip()
        if not product_url and branch:
            host = normalize_store_host(getattr(branch, 'shoplazza_store_host', '') or '')
            handle = str(item.get('product_handle') or item.get('handle') or '').strip()
            if validate_store_host(host):
                product_url = f'https://{host}/products/{quote(handle or product_id or variant_id or "item", safe="")}'
        if not product_url and branch:
            host = normalize_store_host(getattr(branch, 'shoplazza_store_host', '') or '')
            if validate_store_host(host):
                product_url = f'https://{host}/'
        line_item = {
            'variant_id': variant_id,
            'product_id': product_id,
            'quantity': qty,
            'requires_shipping': True,
            'taxable': False,
            'shipping_line_title': shipping_label,
            'title': title,
        }
        if include_compat_fields:
            line_item['name'] = title
            line_item['product_title'] = title
            line_item['image'] = image
            line_item['product_url'] = product_url
        if include_compat_fields and item.get('variant'):
            line_item['variant_title'] = item.get('variant')
        if include_compat_fields and item.get('sku'):
            line_item['sku'] = item.get('sku')
        if include_prices:
            line_cents = max(0, int(item.get('line_cents') or 0))
            unit_cents = max(0, int(item.get('price_cents') or 0))
            compare_at_cents = max(0, int(item.get('compare_at_price_cents') or item.get('compare_at_cents') or item.get('original_price_cents') or unit_cents or 0))
            if line_cents > 0:
                unit_cents = int(round(line_cents / qty))
            if line_cents <= 0 and unit_cents > 0:
                line_cents = unit_cents * qty
            if compare_at_cents <= 0:
                compare_at_cents = unit_cents
            # Some Shoplazza versions cannot calculate catalog price for
            # external checkout orders; always send numeric strings.
            line_item['price'] = _money(unit_cents)
            if include_compat_fields:
                line_item['line_price'] = _money(line_cents or unit_cents * qty)
                line_item['total'] = _money(line_cents or unit_cents * qty)
                line_item['compare_at_price'] = _money(max(compare_at_cents, unit_cents))
        line_items.append(line_item)
    return line_items


def _shoplazza_shipping_line(cart_summary: dict, branch, include_compat_fields: bool = True) -> dict:
    label = cart_summary.get('shipping_label') or branch.shipping_label or 'Standard Shipping'
    price = _money(cart_summary.get('shipping_cents') or 0)
    payload = {
        'title': label,
        'price': price,
        'code': 'external_checkout',
    }
    if include_compat_fields:
        payload['name'] = label
        payload['shipping_price'] = price
    return payload


def _shoplazza_payment_line(local_order_id: str, total_cents: int = 0, currency: str = 'USD') -> dict:
    # Shoplazza validates these fields against its built-in manual payment method.
    return {
        'name': 'Mark payment manually',
        'channel': 'markpay',
        'method': 'markpay',
        'payment_name': 'Mark payment manually',
        'payment_channel': 'markpay',
        'payment_method': 'markpay',
        'transaction_id': local_order_id,
        'transaction_no': local_order_id,
        'paid_total': _money(total_cents),
        'real_paid_total': _money(total_cents),
        'amount': _money(total_cents),
        'currency_code': currency,
    }


def _extract_payment_channels(data: dict) -> list[dict]:
    if not isinstance(data, dict):
        return []
    raw = (
        data.get('payment_channels')
        or data.get('paymentChannels')
        or data.get('channels')
        or data.get('data')
        or data.get('payment_methods')
        or []
    )
    if isinstance(raw, dict):
        for key in ('payment_channels', 'channels', 'list', 'items'):
            if isinstance(raw.get(key), list):
                raw = raw.get(key)
                break
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def _compact_json(value, limit: int = 4000) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except TypeError:
        text = str(value)
    return text[:limit]


def refresh_payment_channels_snapshot(branch) -> list[dict]:
    """Fetch and persist the store's actual payment channels for admin mapping."""
    try:
        data = _api_request(branch, 'GET', '/payment/channels')
    except ValueError as exc:
        if _is_endpoint_not_found(exc):
            branch.shoplazza_payment_channels_snapshot = _compact_json({
                'fetched_at': datetime.utcnow().isoformat(timespec='seconds') + 'Z',
                'error': 'endpoint_not_found',
                'path': '/payment/channels',
                'manual_required': True,
                'message': 'This Shoplazza API version/store does not expose payment channel discovery. Fill name/channel/method manually from the store payment settings or Shoplazza API documentation.',
            })
        raise
    channels = _extract_payment_channels(data)
    branch.shoplazza_payment_channels_snapshot = _compact_json({
        'fetched_at': datetime.utcnow().isoformat(timespec='seconds') + 'Z',
        'channels': channels,
        'raw': data,
    })
    return channels


def _clean_payment_channel_value(value: str, max_len: int = 120) -> str:
    return re.sub(r'[\r\n\t]+', ' ', str(value or '')).strip()[:max_len]


def _clean_theme_id(value: str) -> str:
    value = re.sub(r'[\r\n\t\s]+', '', str(value or '')).strip()
    if not value:
        return ''
    if not re.match(r'^[A-Za-z0-9._:-]{1,128}$', value):
        raise ValueError('店匠主题 ID 只能包含字母、数字、点、下划线、冒号或连字符')
    return value


def _configured_payment_channel(branch) -> dict:
    name = _clean_payment_channel_value(getattr(branch, 'shoplazza_payment_channel_name', '') or '')
    channel = _clean_payment_channel_value(getattr(branch, 'shoplazza_payment_channel', '') or '')
    method = _clean_payment_channel_value(getattr(branch, 'shoplazza_payment_method', '') or '')
    if name and channel and method:
        return {'name': name, 'channel': channel, 'method': method}
    try:
        refresh_payment_channels_snapshot(branch)
        try:
            from models import db
            db.session.commit()
        except Exception:
            pass
    except Exception:
        pass
    snapshot = getattr(branch, 'shoplazza_payment_channels_snapshot', '') or ''
    hint = f' 最近 /payment/channels：{snapshot[:900]}' if snapshot else ''
    raise ValueError(
        'Shoplazza payment channel is not configured for this branch. '
        '请先在超管后台填写 name/channel/method；如果 /payment/channels 不可用，就按店匠后台支付方式或官方文档手动填写。'
        + hint
    )


def _shoplazza_payment_channel_candidates(branch) -> list[dict]:
    try:
        channels = _extract_payment_channels(_api_request(branch, 'GET', '/payment/channels'))
    except ValueError:
        channels = []
    candidates = []
    for channel in channels:
        text = ' '.join(str(channel.get(k) or '') for k in ('name', 'title', 'channel', 'method', 'payment_method', 'payment_channel', 'code', 'id')).lower()
        name = str(channel.get('name') or channel.get('title') or channel.get('payment_name') or channel.get('display_name') or '')
        channel_code = str(channel.get('channel') or channel.get('payment_channel') or channel.get('code') or channel.get('id') or name)
        method = str(channel.get('method') or channel.get('payment_method') or channel.get('type') or channel_code)
        if name or channel_code or method:
            is_manual = any(token in text for token in ('markpay', 'manual', 'mark payment', 'manually', '手动', '标记支付'))
            is_card = any(token in text for token in ('credit', 'card', 'visa', 'master'))
            candidates.append({
                'name': name or channel_code or method,
                'channel': channel_code or name or method,
                'method': method or channel_code or name,
                '_rank': 0 if is_manual else 1 if is_card else 2,
            })
    candidates = sorted(candidates, key=lambda item: item.pop('_rank', 99))
    fallback = [
        {'name': 'Mark payment manually', 'channel': 'markpay', 'method': 'markpay'},
        {'name': '手动标记支付', 'channel': 'markpay', 'method': 'markpay'},
        {'name': 'Manual Payment', 'channel': 'manual', 'method': 'manual'},
        {'name': 'Credit Card', 'channel': 'credit_card', 'method': 'credit_card'},
        {'name': 'Credit Card', 'channel': 'card', 'method': 'card'},
        {'name': 'Credit Card', 'channel': 'Credit Card', 'method': 'Credit Card'},
        {'name': 'Cash on Delivery', 'channel': 'cod', 'method': 'cod'},
    ]
    seen = set()
    out = []
    for item in candidates + fallback:
        key = (item.get('name'), item.get('channel'), item.get('method'))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _shoplazza_payment_line_for_channel(channel: dict, local_order_id: str, total_cents: int = 0, currency: str = 'USD') -> dict:
    line = _shoplazza_payment_line(local_order_id, total_cents, currency)
    line.update({
        'name': channel['name'],
        'channel': channel['channel'],
        'method': channel['method'],
        'payment_name': channel['name'],
        'payment_channel': channel['channel'],
        'payment_method': channel['method'],
    })
    return line


def _shoplazza_order_payload(branch, cart_summary: dict, payment_order: dict, local_order_id: str, paid: bool = False) -> tuple[dict, dict, dict, dict]:
    if not branch_api_ready(branch):
        raise ValueError('Shoplazza API is not configured for this branch')
    address = _address_from_payment_order(payment_order)
    billing_address = _billing_address_from_payment_order(payment_order, address)
    customer = _customer_from_payment_order(payment_order, address)
    shipping_address_payload = _shoplazza_address_payload(address)
    billing_address_payload = _shoplazza_address_payload(billing_address, same_as_receiver=billing_address == address)
    customer_payload = _shoplazza_customer_payload(customer)
    line_items = _shoplazza_order_line_items(cart_summary, include_prices=True, include_compat_fields=True, branch=branch)
    if not line_items:
        raise ValueError('No Shoplazza line items to create order')

    discount_total_cents = int(cart_summary.get('checkout_discount_cents') or 0)
    currency = cart_summary.get('currency') or 'USD'
    shipping_line = _shoplazza_shipping_line(cart_summary, branch, include_compat_fields=False)
    configured_channel = _configured_payment_channel(branch)
    primary_payment_line = _shoplazza_payment_line_for_channel(configured_channel, local_order_id, cart_summary.get('total_cents') or 0, currency)
    note_prefix = 'Paid via external checkout' if paid else 'Pending external checkout'
    note = f'{note_prefix} {local_order_id}' + (
        f" (discount {cart_summary.get('discount_code')})" if cart_summary.get('discount_code') else ''
    )
    order_payload = {
        'currency': currency,
        'email': customer.get('email') or '',
        'phone': customer.get('phone') or '',
        'customer': customer_payload,
        'shipping_address': shipping_address_payload,
        'billing_address': billing_address_payload,
        'line_items': line_items,
        'shipping_line': shipping_line,
        'shipping_lines': [shipping_line],
        'payment_line': primary_payment_line,
        'payment_lines': [primary_payment_line],
        'name': primary_payment_line['name'],
        'channel': primary_payment_line['channel'],
        'method': primary_payment_line['method'],
        'payment_name': primary_payment_line['payment_name'],
        'payment_channel': primary_payment_line['payment_channel'],
        'payment_method': primary_payment_line['payment_method'],
        'transactions': {'id': local_order_id},
        'price_info': {
            'current_extra_total_discounts': _money(discount_total_cents),
            'taxes_included': False,
            'total_shipping_price': _money(cart_summary.get('shipping_cents') or 0),
        },
        'tax_total': '0.00',
        'total_tax': '0.00',
        'discount': _money(discount_total_cents),
        'total_discount': _money(discount_total_cents),
        'order_note': note[:50],
        'note': note[:50],
        'processed_at': datetime.utcnow().isoformat(timespec='seconds') + 'Z',
        'tags': 'external-checkout,paid' if paid else 'external-checkout,pending-payment',
        'send_receipt': False,
        'send_fulfillment_receipt': False,
        'inventory_behaviour': 'decrement_obeying_policy',
    }
    if paid:
        order_payload['transaction_list'] = [{
            'amount': _money(cart_summary.get('total_cents') or 0),
            'gateways': primary_payment_line['name'],
            'processed_at': datetime.utcnow().isoformat(timespec='seconds') + 'Z',
            'status': 'success',
        }]
    else:
        order_payload['financial_status'] = 'pending'
        order_payload['payment_status'] = 'pending'
    return order_payload, configured_channel, primary_payment_line, billing_address_payload or shipping_address_payload


def create_pending_order(branch, cart_summary: dict, payment_order: dict, local_order_id: str) -> dict:
    """发起外部支付前，先在店匠创建一个待支付订单。"""
    order_payload, configured_channel, _, _ = _shoplazza_order_payload(
        branch,
        cart_summary,
        payment_order,
        local_order_id,
        paid=False,
    )
    try:
        created = _api_request(branch, 'POST', '/orders', json={'order': order_payload})
        create_payload_used = {'order': order_payload}
    except ValueError as exc:
        snapshot = getattr(branch, 'shoplazza_payment_channels_snapshot', '') or ''
        raise ValueError(
            'Shoplazza create pending order failed with configured payment channel '
            f"{configured_channel}: {exc}"
            + (f' | /payment/channels snapshot: {snapshot[:900]}' if snapshot else '')
        ) from exc
    order_id = _extract_order_id(created)
    if not order_id:
        raise ValueError('Shoplazza pending order was created but no order id was returned')
    return {
        'order_id': order_id,
        'raw': created,
        'create_payload': create_payload_used,
    }


def mark_order_paid(branch, shoplazza_order_id: str, cart_summary: dict, payment_order: dict, local_order_id: str) -> dict:
    """把已创建的店匠待支付订单标记为支付成功。"""
    if not shoplazza_order_id:
        raise ValueError('Shoplazza order id is required to mark paid')
    _, configured_channel, primary_payment_line, billing_address_payload = _shoplazza_order_payload(
        branch,
        cart_summary,
        payment_order,
        local_order_id,
        paid=True,
    )
    currency = cart_summary.get('currency') or 'USD'
    success_payment_line = dict(primary_payment_line)
    success_payment_line['gateway'] = 'Credit Card'
    payment_success_payload = {
        'billing_address': billing_address_payload,
        'gateway': 'Credit Card',
        'name': success_payment_line['name'],
        'channel': success_payment_line['channel'],
        'method': success_payment_line['method'],
        'payment_name': success_payment_line['payment_name'],
        'payment_channel': success_payment_line['payment_channel'],
        'payment_method': success_payment_line['payment_method'],
        'transaction_id': local_order_id,
        'transaction_no': local_order_id,
        'paid_total': _money(cart_summary.get('total_cents') or 0),
        'amount': _money(cart_summary.get('total_cents') or 0),
        'currency_code': currency,
        'payment_line': success_payment_line,
        'payment_lines': [success_payment_line],
    }
    try:
        _api_request(branch, 'POST', f'/orders/{shoplazza_order_id}/payment/success', json=payment_success_payload)
        payment_payload_used = payment_success_payload
    except ValueError as exc:
        snapshot = getattr(branch, 'shoplazza_payment_channels_snapshot', '') or ''
        raise ValueError(
            'Shoplazza mark paid failed with configured payment channel '
            f"{configured_channel}: {exc}"
            + (f' | /payment/channels snapshot: {snapshot[:900]}' if snapshot else '')
        ) from exc
    return {
        'order_id': shoplazza_order_id,
        'payment_payload': payment_payload_used,
    }


def create_paid_order(branch, cart_summary: dict, payment_order: dict, local_order_id: str) -> dict:
    """兼容旧调用：创建店匠订单后立即标记 Paid。"""
    order_payload, configured_channel, _, _ = _shoplazza_order_payload(
        branch,
        cart_summary,
        payment_order,
        local_order_id,
        paid=True,
    )
    try:
        created = _api_request(branch, 'POST', '/orders', json={'order': order_payload})
        create_payload_used = {'order': order_payload}
    except ValueError as exc:
        snapshot = getattr(branch, 'shoplazza_payment_channels_snapshot', '') or ''
        raise ValueError(
            'Shoplazza create order failed with configured payment channel '
            f"{configured_channel}: {exc}"
            + (f' | /payment/channels snapshot: {snapshot[:900]}' if snapshot else '')
        ) from exc
    order_id = _extract_order_id(created)
    if not order_id:
        raise ValueError('Shoplazza order was created but no order id was returned')
    paid = mark_order_paid(branch, order_id, cart_summary, payment_order, local_order_id)
    return {
        'order_id': order_id,
        'raw': created,
        'create_payload': create_payload_used,
        'payment_payload': paid.get('payment_payload'),
    }


def parse_shoplazza_form(form) -> dict:
    """从超管表单解析店匠相关字段。"""
    def getlist(name):
        if hasattr(form, 'getlist'):
            return form.getlist(name)
        value = form.get(name)
        return value if isinstance(value, list) else ([value] if value is not None else [])

    layout = (form.get('checkout_layout') or 'single').strip().lower()
    if layout not in ('single', 'steps'):
        layout = 'single'
    label = (form.get('shipping_label') or 'Standard Shipping').strip()[:100]
    shipping_note = _clean_display_name(
        form.get('shipping_note') or 'Tracked delivery after payment confirmation',
        180,
    )
    free_shipping_hint = _clean_display_name(
        form.get('free_shipping_hint') or 'Add {amount} more for free shipping',
        180,
    )
    try:
        shipping_cents = int(float(form.get('shipping_fee') or 0) * 100)
    except (TypeError, ValueError):
        shipping_cents = 0
    if shipping_cents < 0:
        shipping_cents = 0
    rules = []
    shipping_min_values = getlist('shipping_min_subtotal[]')
    shipping_amount_values = getlist('shipping_amount[]')
    shipping_label_values = getlist('shipping_rule_label[]')
    visual_shipping_count = max(len(shipping_min_values), len(shipping_amount_values), len(shipping_label_values))
    for i in range(min(20, visual_shipping_count)):
        min_raw = (shipping_min_values[i] if i < len(shipping_min_values) else '')
        ship_raw = (shipping_amount_values[i] if i < len(shipping_amount_values) else '')
        row_label = (shipping_label_values[i] if i < len(shipping_label_values) else '')
        if not any(str(v or '').strip() for v in (min_raw, ship_raw, row_label)):
            continue
        if ship_raw in (None, ''):
            raise ValueError(f'阶梯运费第 {i + 1} 行需要填写运费金额')
        try:
            min_cents = int(round(float(min_raw or 0) * 100))
            ship_cents = int(round(float(ship_raw or 0) * 100))
        except (TypeError, ValueError):
            raise ValueError(f'阶梯运费第 {i + 1} 行金额格式不正确')
        rules.append({
            'min_subtotal_cents': max(0, min_cents),
            'shipping_cents': max(0, ship_cents),
            'label': _clean_display_name(row_label or label or 'Standard Shipping', 100),
        })
    shipping_visual_mode = form.get('shipping_rules_mode') == 'visual'
    raw_rules = (form.get('shipping_rules') or '').strip()
    if not shipping_visual_mode and not rules and raw_rules:
        try:
            parsed = json.loads(raw_rules)
        except ValueError:
            parsed = []
        if isinstance(parsed, list):
            for item in parsed[:20]:
                if not isinstance(item, dict):
                    continue
                try:
                    min_value = item.get('min_subtotal')
                    min_cents = int(item.get('min_subtotal_cents') or 0) if min_value is None else int(round(float(min_value or 0) * 100))
                    ship_value = item.get('shipping')
                    ship_cents = int(item.get('shipping_cents') or 0) if ship_value is None else int(round(float(ship_value or 0) * 100))
                except (TypeError, ValueError):
                    continue
                rules.append({
                    'min_subtotal_cents': max(0, min_cents),
                    'shipping_cents': max(0, ship_cents),
                    'label': _clean_display_name(item.get('label') or label or 'Standard Shipping', 100),
                })
    if rules and shipping_cents == 0 and min(int(rule.get('min_subtotal_cents') or 0) for rule in rules) > 0:
        raise ValueError('已设置满额运费规则，但固定运费为 0；未满门槛也会免邮。请填写固定运费，或添加“满 0 运费多少”的基础规则。')
    discount_rules_out = []
    discount_source = (form.get('discount_source') or 'local').strip().lower()
    if discount_source not in DISCOUNT_SOURCE_MODES:
        discount_source = 'local'
    exit_offer_code = re.sub(r'\s+', '', str(form.get('exit_offer_code') or '')).upper()[:40]
    exit_offer_kicker = _clean_display_name(form.get('exit_offer_kicker') or 'Limited checkout offer', 120)
    exit_offer_title = _clean_display_name(form.get('exit_offer_title') or 'Wait, take an extra offer', 120)
    exit_offer_message = _clean_display_name(form.get('exit_offer_message') or 'Apply this limited checkout offer before you leave.', 240)
    exit_offer_image_url = str(form.get('exit_offer_image_url') or '').strip()[:500]
    if exit_offer_image_url and not re.match(r'^https?://', exit_offer_image_url, flags=re.IGNORECASE):
        raise ValueError('挽留海报图片必须是 http 或 https 图片地址')
    exit_offer_apply_text = _clean_display_name(form.get('exit_offer_apply_text') or 'Apply offer', 80)
    exit_offer_decline_text = _clean_display_name(form.get('exit_offer_decline_text') or 'No thanks', 80)
    discount_codes = getlist('discount_code[]')
    discount_types = getlist('discount_type[]')
    discount_values = getlist('discount_value[]')
    discount_min_values = getlist('discount_min_subtotal[]')
    discount_max_values = getlist('discount_max_discount[]')
    discount_labels = getlist('discount_label[]')
    visual_discount_count = max(
        len(discount_codes), len(discount_types), len(discount_values),
        len(discount_min_values), len(discount_max_values), len(discount_labels),
    )
    for i in range(min(50, visual_discount_count)):
        code_raw = discount_codes[i] if i < len(discount_codes) else ''
        kind_raw = discount_types[i] if i < len(discount_types) else 'percent'
        value_raw = discount_values[i] if i < len(discount_values) else ''
        min_raw = discount_min_values[i] if i < len(discount_min_values) else ''
        max_raw = discount_max_values[i] if i < len(discount_max_values) else ''
        label_raw = discount_labels[i] if i < len(discount_labels) else ''
        if not any(str(v or '').strip() for v in (code_raw, value_raw, min_raw, max_raw, label_raw)):
            continue
        code = re.sub(r'\s+', '', str(code_raw)).upper()[:40]
        if not code:
            raise ValueError(f'优惠码第 {i + 1} 行需要填写优惠码')
        kind = str(kind_raw or 'percent').strip().lower()
        if kind not in ('percent', 'fixed'):
            raise ValueError(f'优惠码第 {i + 1} 行折扣类型不正确')
        try:
            value = float(value_raw or 0)
            min_cents = int(round(float(min_raw or 0) * 100))
            max_raw = max_raw or 0
            max_cents = int(round(float(max_raw or 0) * 100))
        except (TypeError, ValueError):
            raise ValueError(f'优惠码第 {i + 1} 行金额格式不正确')
        if value <= 0:
            raise ValueError(f'优惠码第 {i + 1} 行优惠值必须大于 0')
        discount_rules_out.append({
            'code': code,
            'type': kind,
            'value': min(95.0, value) if kind == 'percent' else round(value, 2),
            'min_subtotal_cents': max(0, min_cents),
            'max_discount_cents': max(0, max_cents),
            'label': _clean_display_name(label_raw or code, 100),
            'active': True,
        })
    discount_visual_mode = form.get('discount_rules_mode') == 'visual'
    raw_discount_rules = (form.get('discount_rules') or '').strip()
    if not discount_visual_mode and not discount_rules_out and raw_discount_rules:
        try:
            parsed_discounts = json.loads(raw_discount_rules)
        except ValueError:
            raise ValueError('优惠码规则 JSON 格式错误')
        if not isinstance(parsed_discounts, list):
            raise ValueError('优惠码规则必须是 JSON 数组')
        for item in parsed_discounts[:50]:
            if not isinstance(item, dict):
                continue
            code = re.sub(r'\s+', '', str(item.get('code') or '')).upper()[:40]
            kind = str(item.get('type') or 'percent').strip().lower()
            if not code or kind not in ('percent', 'fixed'):
                continue
            try:
                value = float(item.get('value') or 0)
                min_value = item.get('min_subtotal')
                min_cents = int(item.get('min_subtotal_cents') or 0) if min_value is None else int(round(float(min_value or 0) * 100))
                max_value = item.get('max_discount')
                max_cents = int(item.get('max_discount_cents') or 0) if max_value is None else int(round(float(max_value or 0) * 100))
            except (TypeError, ValueError):
                continue
            if value <= 0:
                continue
            discount_rules_out.append({
                'code': code,
                'type': kind,
                'value': min(95.0, value) if kind == 'percent' else round(value, 2),
                'min_subtotal_cents': max(0, min_cents),
                'max_discount_cents': max(0, max_cents),
                'label': _clean_display_name(item.get('label') or code, 100),
                'active': item.get('active') is not False,
            })
        if raw_discount_rules and not discount_rules_out:
            raise ValueError('优惠码规则至少需要一个有效 code')
    host = normalize_store_host(form.get('shoplazza_store_host', ''))
    api_ver = normalize_api_version(form.get('shoplazza_api_version') or DEFAULT_API_VERSION)
    token = (form.get('shoplazza_access_token') or '').strip()
    theme_id = _clean_theme_id(form.get('shoplazza_theme_id') or '')
    payment_channel_name = _clean_payment_channel_value(form.get('shoplazza_payment_channel_name') or '')
    payment_channel = _clean_payment_channel_value(form.get('shoplazza_payment_channel') or '')
    payment_method = _clean_payment_channel_value(form.get('shoplazza_payment_method') or '')
    return {
        'checkout_layout': layout,
        'shipping_label': label or 'Standard Shipping',
        'shipping_fee_cents': shipping_cents,
        'shipping_rules_json': json.dumps(sorted(rules, key=lambda r: r['min_subtotal_cents']), ensure_ascii=False) if rules or (raw_rules and not shipping_visual_mode) else '',
        'shipping_note': shipping_note or 'Tracked delivery after payment confirmation',
        'free_shipping_hint': free_shipping_hint or 'Add {amount} more for free shipping',
        'discount_source': discount_source,
        'discount_rules_json': json.dumps(discount_rules_out, ensure_ascii=False) if discount_rules_out or (raw_discount_rules and not discount_visual_mode) else '',
        'exit_offer_enabled': form.get('exit_offer_enabled') == '1',
        'exit_offer_code': exit_offer_code,
        'exit_offer_kicker': exit_offer_kicker,
        'exit_offer_title': exit_offer_title,
        'exit_offer_message': exit_offer_message,
        'exit_offer_image_url': exit_offer_image_url,
        'exit_offer_apply_text': exit_offer_apply_text,
        'exit_offer_decline_text': exit_offer_decline_text,
        'shoplazza_store_host': host,
        'shoplazza_api_version': api_ver or DEFAULT_API_VERSION,
        'shoplazza_access_token': token,
        'shoplazza_theme_id': theme_id,
        'shoplazza_payment_channel_name': payment_channel_name,
        'shoplazza_payment_channel': payment_channel,
        'shoplazza_payment_method': payment_method,
    }


def apply_shoplazza_fields(branch, fields: dict, *, update_token: bool = True, sync_identity: bool = True):
    """把解析后的字段写到 Branch 模型。"""
    if 'checkout_layout' in fields:
        branch.checkout_layout = fields['checkout_layout']
    if 'shipping_label' in fields:
        branch.shipping_label = fields['shipping_label']
    if 'shipping_fee_cents' in fields:
        branch.shipping_fee_cents = fields['shipping_fee_cents']
    if 'shipping_rules_json' in fields:
        branch.shipping_rules_json = fields['shipping_rules_json'] or None
    if 'shipping_note' in fields:
        branch.shipping_note = fields['shipping_note'] or 'Tracked delivery after payment confirmation'
    if 'free_shipping_hint' in fields:
        branch.free_shipping_hint = fields['free_shipping_hint'] or 'Add {amount} more for free shipping'
    if 'discount_rules_json' in fields:
        branch.discount_rules_json = fields['discount_rules_json'] or None
    if 'discount_source' in fields:
        branch.discount_source = fields['discount_source'] if fields['discount_source'] in DISCOUNT_SOURCE_MODES else 'local'
    if 'exit_offer_enabled' in fields:
        branch.exit_offer_enabled = bool(fields['exit_offer_enabled'])
    if 'exit_offer_code' in fields:
        branch.exit_offer_code = fields['exit_offer_code'] or None
    if 'exit_offer_kicker' in fields:
        branch.exit_offer_kicker = fields['exit_offer_kicker'] or 'Limited checkout offer'
    if 'exit_offer_title' in fields:
        branch.exit_offer_title = fields['exit_offer_title'] or 'Wait, take an extra offer'
    if 'exit_offer_message' in fields:
        branch.exit_offer_message = fields['exit_offer_message'] or 'Apply this limited checkout offer before you leave.'
    if 'exit_offer_image_url' in fields:
        branch.exit_offer_image_url = fields['exit_offer_image_url'] or None
    if 'exit_offer_apply_text' in fields:
        branch.exit_offer_apply_text = fields['exit_offer_apply_text'] or 'Apply offer'
    if 'exit_offer_decline_text' in fields:
        branch.exit_offer_decline_text = fields['exit_offer_decline_text'] or 'No thanks'
    if 'shoplazza_store_host' in fields:
        branch.shoplazza_store_host = fields['shoplazza_store_host'] or None
    if 'shoplazza_api_version' in fields:
        branch.shoplazza_api_version = fields['shoplazza_api_version']
    if 'shoplazza_theme_id' in fields:
        branch.shoplazza_theme_id = fields['shoplazza_theme_id'] or None
    if 'shoplazza_payment_channel_name' in fields:
        branch.shoplazza_payment_channel_name = fields['shoplazza_payment_channel_name'] or None
    if 'shoplazza_payment_channel' in fields:
        branch.shoplazza_payment_channel = fields['shoplazza_payment_channel'] or None
    if 'shoplazza_payment_method' in fields:
        branch.shoplazza_payment_method = fields['shoplazza_payment_method'] or None
    if update_token and fields.get('shoplazza_access_token'):
        set_branch_access_token(branch, fields['shoplazza_access_token'])
    if sync_identity:
        try:
            sync_branch_store_name(branch)
        except Exception:
            pass
