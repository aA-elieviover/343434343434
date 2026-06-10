"""分部后台 (子后台) — 严格阉割版

绝对红线：
- 完整卡号/CVV/解密数据 → 永远不暴露给分部
- 凭证管理 / 费率管理 → 完全不存在路由
- 订单详情接口 → 完全不存在路由
- 分部只看自己 branch_id 的订单脱敏摘要 + 自己范围的统计
"""
from datetime import datetime
import json
import re

from flask import Blueprint, request, session, render_template_string, redirect
from sqlalchemy import func
from models import db, PaymentOrder
from branches import (
    get_branch_by_slug, verify_branch_password, branch_admin_required, is_valid_slug
)

branch_admin_bp = Blueprint('branch_admin', __name__)

SHOPLAZZA_BRANCH_SETTINGS_FIELDS = {
    'shipping_label',
    'shipping_fee_cents',
    'shipping_rules_json',
    'shipping_note',
    'free_shipping_hint',
    'discount_source',
    'discount_rules_json',
    'exit_offer_enabled',
    'exit_offer_code',
    'exit_offer_kicker',
    'exit_offer_title',
    'exit_offer_message',
    'exit_offer_image_url',
    'exit_offer_apply_text',
    'exit_offer_decline_text',
}

def _json_list(raw: str):
    try:
        data = json.loads(raw or '[]')
    except (TypeError, ValueError):
        return []
    return data if isinstance(data, list) else []


def _clean_pixel_setting(value: str, max_len=160) -> str | None:
    value = str(value or '').strip()[:max_len]
    if not value:
        return None
    if not re.match(r'^[A-Za-z0-9_\-./:]+$', value):
        raise ValueError('广告像素 ID 只能包含字母、数字、横线、下划线、点、斜杠或冒号，不能填写脚本代码。')
    return value

BRANCH_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ branch.name if branch else '分部登录' }} - 分部后台</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f7fa;color:#333;padding:20px;min-height:100vh}
  .login-box{max-width:420px;margin:80px auto;background:white;padding:38px;border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,.08)}
  .login-box h1{font-size:22px;margin-bottom:8px;color:#2c3e50}
  .login-box .sub{color:#888;font-size:13px;margin-bottom:22px}
  .form-group{margin-bottom:16px}
  .form-group label{display:block;margin-bottom:6px;color:#555;font-size:13px;font-weight:600}
  .form-group input,.form-group select,.form-group textarea{width:100%;padding:11px 12px;border:1px solid #ddd;border-radius:6px;font-size:14px;background:white}
  .form-group input:focus,.form-group select:focus,.form-group textarea:focus{outline:none;border-color:#667eea}
  .btn{background:#667eea;color:white;border:none;padding:12px 28px;border-radius:6px;cursor:pointer;font-size:15px;font-weight:600;width:100%}
  .btn:hover{background:#5568d3}
  .error{background:#fee;border-left:4px solid #f44;padding:10px 14px;border-radius:4px;color:#c33;margin-bottom:14px;font-size:13px}
  .success{background:#ecfdf5;border-left:4px solid #10b981;padding:10px 14px;border-radius:4px;color:#047857;margin-bottom:14px;font-size:13px}
  .container{max-width:1200px;margin:0 auto}
  .header{background:white;padding:18px 24px;border-radius:8px;box-shadow:0 2px 6px rgba(0,0,0,.06);margin-bottom:20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
  .header h1{font-size:20px;color:#2c3e50}
  .header .sub{color:#888;font-size:12px;margin-top:3px}
  .header .actions a{color:#667eea;text-decoration:none;font-size:13px;margin-left:14px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:20px}
  .stat{background:white;padding:18px;border-radius:8px;box-shadow:0 2px 6px rgba(0,0,0,.06)}
  .stat .label{color:#888;font-size:12px;margin-bottom:6px}
  .stat .val{font-size:24px;font-weight:700;color:#2c3e50}
  .stat.success .val{color:#16a34a}
  .stat.failed .val{color:#dc2626}
  .card{background:white;border-radius:8px;box-shadow:0 2px 6px rgba(0,0,0,.06);padding:20px;margin-bottom:18px}
  .filters{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
  .filters input,.filters select{padding:8px 12px;border:1px solid #ddd;border-radius:5px;font-size:13px}
  .filters button{background:#667eea;color:white;border:none;padding:8px 18px;border-radius:5px;cursor:pointer;font-size:13px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th{background:#f8f9fa;padding:11px 10px;text-align:left;color:#555;font-weight:600;border-bottom:2px solid #e0e0e0}
  td{padding:11px 10px;border-bottom:1px solid #f0f0f0}
  tr:hover{background:#fafbfc}
  .badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:11px;font-weight:600}
  .badge.SUCCEEDED{background:#d1fae5;color:#065f46}
  .badge.FAILED,.badge.CARD_DECLINED,.badge.VALIDATION_ERROR{background:#fee2e2;color:#991b1b}
  .badge.PENDING{background:#fef3c7;color:#92400e}
  .empty{text-align:center;padding:40px;color:#999}
  .pagination{display:flex;gap:6px;justify-content:center;margin-top:18px}
  .pagination a,.pagination span{padding:6px 12px;border:1px solid #ddd;border-radius:4px;text-decoration:none;color:#555;font-size:13px}
  .pagination .current{background:#667eea;color:white;border-color:#667eea}
  .notice{background:#eef6ff;border-left:4px solid #667eea;padding:10px 14px;border-radius:4px;color:#1e40af;font-size:12px;margin-bottom:14px}
  .branch-tabs{display:flex;gap:10px;margin:0 0 18px;flex-wrap:wrap}
  .tab-btn{border:1px solid #d8def8;background:white;color:#475569;border-radius:999px;padding:10px 18px;font-size:14px;font-weight:700;cursor:pointer;box-shadow:0 1px 4px rgba(15,23,42,.04)}
  .tab-btn.active{background:#667eea;color:white;border-color:#667eea;box-shadow:0 6px 18px rgba(102,126,234,.25)}
  .tab-panel[hidden]{display:none!important}
  .settings-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  .settings-grid .full{grid-column:1/-1}
  .section-title{font-size:15px;margin:0 0 10px;color:#2c3e50}
  .hint{font-size:11px;color:#888;margin-top:4px;line-height:1.55}
  .rule-list{display:grid;gap:8px}
  .rule-row{display:grid;grid-template-columns:repeat(4,minmax(0,1fr)) auto;gap:8px;align-items:end;padding:10px;background:#f8fafc;border:1px solid #e5e7eb;border-radius:8px}
  .discount-row{grid-template-columns:1.15fr .9fr .8fr .8fr .8fr auto}
  .small-btn{background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;padding:7px 10px;border-radius:5px;cursor:pointer;font-size:12px}
  .danger-btn{background:#fee2e2;color:#991b1b;border:0;border-radius:5px;padding:9px;cursor:pointer}
  @media(max-width:760px){.branch-tabs{display:grid;grid-template-columns:1fr 1fr}.tab-btn{width:100%;padding:11px 10px}.settings-grid{grid-template-columns:1fr}.settings-grid .full{grid-column:auto}.rule-row,.discount-row{grid-template-columns:1fr}.rule-row .wide{grid-column:auto}}
</style>
</head>
<body>
{% if not logged_in %}
  <div class="login-box">
    <h1>🔐 {{ branch.name }}</h1>
    <div class="sub">分部后台登录 · slug: <code>{{ branch.slug }}</code></div>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    <form method="POST">
      <input type="hidden" name="action" value="login">
      <div class="form-group">
        <label>密码</label>
        <input type="password" name="password" required autofocus>
      </div>
      <button type="submit" class="btn">登 录</button>
    </form>
  </div>
{% else %}
  <div class="container">
    <div class="header">
      <div>
        <h1>📊 {{ branch.name }}</h1>
      </div>
      <div class="actions">
        <a href="?action=logout">退出登录</a>
      </div>
    </div>

    {% if save_message %}<div class="success">{{ save_message }}</div>{% endif %}
    {% if save_error %}<div class="error">{{ save_error }}</div>{% endif %}

    {% if branch.branch_type == 'shoplazza' %}
    <div class="branch-tabs" role="tablist" aria-label="分部后台导航">
      <button type="button" class="tab-btn active" data-branch-tab="orders" role="tab">订单数据</button>
      <button type="button" class="tab-btn" data-branch-tab="settings" role="tab">店铺设置</button>
    </div>
    <div class="card tab-panel" data-tab-panel="settings">
      <h2 class="section-title">店铺设置</h2>
      <div class="notice">分部只维护本店铺的运费、优惠码和退出挽留；API、费率、密码等由超级管理员维护。</div>
      <form method="POST" id="shoplazza-settings-form">
        <input type="hidden" name="action" value="update_shoplazza_settings">
        <input type="hidden" name="shipping_rules_mode" value="visual">
        <input type="hidden" name="discount_rules_mode" value="visual">
        <input type="hidden" name="settings_js_ready" id="settings-js-ready" value="0">
        <div class="settings-grid">
          <div class="form-group">
            <label>固定运费（美元）</label>
            <input type="number" name="shipping_fee" min="0" step="0.01" value="{{ '%.2f'|format((branch.shipping_fee_cents or 0) / 100) }}">
            <div class="hint">未命中任何阶梯规则时收取的运费。</div>
          </div>
          <div class="form-group">
            <label>运费名称</label>
            <input type="text" name="shipping_label" maxlength="100" value="{{ branch.shipping_label or 'Standard Shipping' }}">
          </div>
          <div class="form-group">
            <label>配送说明文案</label>
            <input type="text" name="shipping_note" maxlength="180" value="{{ branch.shipping_note or 'Tracked delivery after payment confirmation' }}">
          </div>
          <div class="form-group">
            <label>免邮引导文案</label>
            <input type="text" name="free_shipping_hint" maxlength="180" value="{{ branch.free_shipping_hint or 'Add {amount} more for free shipping' }}">
            <div class="hint"><code>{amount}</code> 会自动替换为还差金额。</div>
          </div>
          <div class="form-group full">
            <label>阶梯运费规则</label>
            <div id="shipping-rule-list" class="rule-list"></div>
            <button type="button" class="small-btn" onclick="addShippingRuleRow()">+ 添加运费规则</button>
            <div class="hint">例如满 100 免邮：固定运费填 9.99，再添加规则“满 100 / 运费 0 / Free Shipping”。命中的最高门槛生效。</div>
          </div>
          <div class="form-group">
            <label>优惠码来源</label>
            <select name="discount_source">
              <option value="local" {% if (branch.discount_source or 'local') == 'local' %}selected{% endif %}>只用我们后台优惠码</option>
              <option value="shoplazza_first" {% if branch.discount_source == 'shoplazza_first' %}selected{% endif %}>店匠官方优先，失败再用我们后台</option>
              <option value="shoplazza" {% if branch.discount_source == 'shoplazza' %}selected{% endif %}>只用店匠官方优惠码</option>
            </select>
          </div>
          <div class="form-group">
            <label>离开挽留优惠</label>
            <select name="exit_offer_enabled">
              <option value="0" {% if not branch.exit_offer_enabled %}selected{% endif %}>关闭</option>
              <option value="1" {% if branch.exit_offer_enabled %}selected{% endif %}>开启：客户准备离开时弹出一次优惠提示</option>
            </select>
          </div>
          <div class="form-group full">
            <label>本地优惠码规则</label>
            <div id="discount-rule-list" class="rule-list"></div>
            <button type="button" class="small-btn" onclick="addDiscountRuleRow()">+ 添加优惠码</button>
            <div class="hint">删除所有行即关闭本地优惠码。优惠码最终仍由后端按本分部规则验证。</div>
          </div>
          <div class="form-group">
            <label>挽留优惠码</label>
            <input type="text" name="exit_offer_code" maxlength="40" placeholder="例如 SAVE5" value="{{ branch.exit_offer_code or '' }}">
          </div>
          <div class="form-group">
            <label>海报图片 URL（可选）</label>
            <input type="url" name="exit_offer_image_url" maxlength="500" placeholder="https://cdn.example.com/checkout-offer.jpg" value="{{ branch.exit_offer_image_url or '' }}">
          </div>
          <div class="form-group">
            <label>海报小标题</label>
            <input type="text" name="exit_offer_kicker" maxlength="120" value="{{ branch.exit_offer_kicker or 'Limited checkout offer' }}">
          </div>
          <div class="form-group">
            <label>弹窗标题</label>
            <input type="text" name="exit_offer_title" maxlength="120" value="{{ branch.exit_offer_title or 'Wait, take an extra offer' }}">
          </div>
          <div class="form-group full">
            <label>弹窗文案</label>
            <input type="text" name="exit_offer_message" maxlength="240" value="{{ branch.exit_offer_message or 'Apply this limited checkout offer before you leave.' }}">
          </div>
          <div class="form-group">
            <label>应用按钮文字</label>
            <input type="text" name="exit_offer_apply_text" maxlength="80" value="{{ branch.exit_offer_apply_text or 'Apply offer' }}">
          </div>
          <div class="form-group">
            <label>拒绝按钮文字</label>
            <input type="text" name="exit_offer_decline_text" maxlength="80" value="{{ branch.exit_offer_decline_text or 'No thanks' }}">
          </div>
          <div class="form-group full">
            <label>广告像素（可选）</label>
            <div class="notice" style="margin-bottom:10px;">支付成功页会自动回传 Purchase/CompletePayment 事件。这里只填像素 ID 或转化标签，不要粘贴整段脚本。</div>
          </div>
          <div class="form-group">
            <label>Meta Pixel ID</label>
            <input type="text" name="meta_pixel_id" maxlength="80" placeholder="例如 123456789012345" value="{{ branch.meta_pixel_id or '' }}">
          </div>
          <div class="form-group">
            <label>TikTok Pixel ID</label>
            <input type="text" name="tiktok_pixel_id" maxlength="80" placeholder="例如 CXXXXXXXXXXXX" value="{{ branch.tiktok_pixel_id or '' }}">
          </div>
          <div class="form-group">
            <label>Google Tag ID</label>
            <input type="text" name="google_tag_id" maxlength="80" placeholder="G-XXXX 或 AW-XXXX" value="{{ branch.google_tag_id or '' }}">
          </div>
          <div class="form-group">
            <label>Google Ads 转化 send_to（可选）</label>
            <input type="text" name="google_ads_send_to" maxlength="160" placeholder="AW-XXXX/label" value="{{ branch.google_ads_send_to or '' }}">
            <div class="hint">不填时只发 GA4 purchase；填写后额外发 Google Ads conversion。</div>
          </div>
        </div>
        <button type="submit" class="btn" style="margin-top:8px;max-width:220px;">保存运营配置</button>
      </form>
    </div>
    {% endif %}

    <div class="card tab-panel" data-tab-panel="orders">
      <h2 class="section-title">订单数据</h2>
      <div class="stats">
        <div class="stat"><div class="label">订单总数</div><div class="val">{{ stats.total }}</div></div>
        <div class="stat success"><div class="label">成功 · 金额</div><div class="val">${{ "%.2f"|format(stats.success_amount) }}</div></div>
        <div class="stat failed"><div class="label">失败 · 金额</div><div class="val">${{ "%.2f"|format(stats.failed_amount) }}</div></div>
        <div class="stat"><div class="label">成功率</div><div class="val">{{ stats.success_rate }}%</div></div>
      </div>
      <form method="GET" class="filters" style="align-items:flex-end;">
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">订单号</label>
          <input type="text" name="search" placeholder="订单号关键字" value="{{ search }}" style="width:160px;"></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">卡号末4位</label>
          <input type="text" name="last4" placeholder="如 4242" maxlength="4" value="{{ last4 }}" style="width:90px;"></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">客户邮箱</label>
          <input type="text" name="email" placeholder="email 关键字" value="{{ email }}" style="width:150px;"></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">状态</label>
          <select name="status">
            <option value="">全部</option>
            <option value="SUCCEEDED" {% if status_filter=='SUCCEEDED' %}selected{% endif %}>成功</option>
            <option value="FAILED" {% if status_filter=='FAILED' %}selected{% endif %}>失败</option>
            <option value="PENDING" {% if status_filter=='PENDING' %}selected{% endif %}>处理中</option>
          </select></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">起始日期</label>
          <input type="date" name="start_date" value="{{ start_date }}"></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">结束日期</label>
          <input type="date" name="end_date" value="{{ end_date }}"></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">最小金额 $</label>
          <input type="number" name="min_amount" min="0" step="0.01" value="{{ min_amount }}" style="width:90px;"></div>
        <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">最大金额 $</label>
          <input type="number" name="max_amount" min="0" step="0.01" value="{{ max_amount }}" style="width:90px;"></div>
        <button type="submit">🔍 筛选</button>
        <a href="?" style="background:#999;color:white;padding:8px 14px;border-radius:5px;text-decoration:none;font-size:13px;">清除</a>
      </form>
      <div style="margin:8px 0 14px;color:#888;font-size:12px;">共 <strong>{{ total }}</strong> 条匹配，当前第 {{ page }} / {{ total_pages }} 页</div>

      <table>
        <thead>
          <tr>
            <th>订单号</th><th>店铺订单号</th><th>时间</th><th>金额</th><th>卡号</th><th>客户</th><th>状态</th>
          </tr>
        </thead>
        <tbody>
          {% for o in orders %}
          <tr>
            <td><code style="font-size:12px">{{ o.merchant_order_id }}</code></td>
            <td>{% if o.external_order_id %}<code style="font-size:12px">{{ o.external_order_id }}</code>{% else %}<span style="color:#bbb">-</span>{% endif %}</td>
            <td>{{ o.created_at.strftime('%Y-%m-%d %H:%M') if o.created_at else '-' }}</td>
            <td><strong>{{ o.currency }} {{ "%.2f"|format((o.base_amount_cents or o.amount_cents or 0) / 100) }}</strong></td>
            <td>•••• {{ o.card_last4 or '----' }}</td>
            <td>{{ o.customer_name or '-' }}</td>
            <td><span class="badge {{ o.status }}">{{ o.status }}</span></td>
          </tr>
          {% else %}
          <tr><td colspan="7" class="empty">暂无订单</td></tr>
          {% endfor %}
        </tbody>
      </table>

      {% if total_pages > 1 %}
      <div class="pagination">
        {% if page > 1 %}<a href="?page={{ page-1 }}{% if filter_qs %}&{{ filter_qs }}{% endif %}">‹ 上一页</a>{% endif %}
        <span class="current">第 {{ page }} / {{ total_pages }} 页 · 共 {{ total }} 条</span>
        {% if page < total_pages %}<a href="?page={{ page+1 }}{% if filter_qs %}&{{ filter_qs }}{% endif %}">下一页 ›</a>{% endif %}
      </div>
      {% endif %}
    </div>
  </div>
{% endif %}
</body>
{% if logged_in and branch.branch_type == 'shoplazza' %}
<script>
  const initialShippingRules = {{ shipping_rules|tojson }};
  const initialDiscountRules = {{ discount_rules|tojson }};
  function moneyFromCents(cents) { return ((parseInt(cents || 0, 10) || 0) / 100).toFixed(2); }
  function escapeAttr(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }
  function addShippingRuleRow(data) {
    const list = document.getElementById('shipping-rule-list');
    if (!list) return;
    const row = document.createElement('div');
    row.className = 'rule-row';
    row.innerHTML = `
      <div><label>满多少</label><input type="number" name="shipping_min_subtotal[]" min="0" step="0.01" value="${data && data.min_subtotal_cents != null ? moneyFromCents(data.min_subtotal_cents) : ''}" placeholder="100"></div>
      <div><label>运费</label><input type="number" name="shipping_amount[]" min="0" step="0.01" value="${data && data.shipping_cents != null ? moneyFromCents(data.shipping_cents) : ''}" placeholder="0"></div>
      <div class="wide" style="grid-column:span 2;"><label>显示名称</label><input type="text" name="shipping_rule_label[]" value="${escapeAttr(data && data.label || '')}" placeholder="Free Shipping"></div>
      <button type="button" class="danger-btn" onclick="this.parentNode.remove()">删除</button>`;
    list.appendChild(row);
  }
  function addDiscountRuleRow(data) {
    const list = document.getElementById('discount-rule-list');
    if (!list) return;
    const row = document.createElement('div');
    row.className = 'rule-row discount-row';
    row.innerHTML = `
      <div><label>优惠码</label><input type="text" name="discount_code[]" value="${escapeAttr(data && data.code || '')}" placeholder="SAVE10"></div>
      <div><label>类型</label><select name="discount_type[]"><option value="percent" ${!data || data.type !== 'fixed' ? 'selected' : ''}>百分比</option><option value="fixed" ${data && data.type === 'fixed' ? 'selected' : ''}>固定金额</option></select></div>
      <div><label>优惠值</label><input type="number" name="discount_value[]" min="0" step="0.01" value="${data && data.value != null ? escapeAttr(String(data.value)) : ''}" placeholder="10"></div>
      <div><label>满多少</label><input type="number" name="discount_min_subtotal[]" min="0" step="0.01" value="${data && data.min_subtotal_cents != null ? moneyFromCents(data.min_subtotal_cents) : ''}" placeholder="50"></div>
      <div><label>最多减</label><input type="number" name="discount_max_discount[]" min="0" step="0.01" value="${data && data.max_discount_cents ? moneyFromCents(data.max_discount_cents) : ''}" placeholder="可空"></div>
      <button type="button" class="danger-btn" onclick="this.parentNode.remove()">删除</button>
      <div style="grid-column:1/-1;"><label>前台显示名称</label><input type="text" name="discount_label[]" value="${escapeAttr(data && data.label || '')}" placeholder="10% off"></div>`;
    list.appendChild(row);
  }
  initialShippingRules.forEach(addShippingRuleRow);
  initialDiscountRules.forEach(addDiscountRuleRow);
  const settingsJsReady = document.getElementById('settings-js-ready');
  if (settingsJsReady) settingsJsReady.value = '1';
  const tabStorageKey = 'branch_admin_tab_' + window.location.pathname;
  const preferredInitialTab = {{ ('settings' if save_message or save_error else 'orders')|tojson }};
  function switchBranchTab(tab) {
    const activeTab = tab === 'settings' ? 'settings' : 'orders';
    document.querySelectorAll('[data-tab-panel]').forEach(panel => {
      panel.hidden = panel.dataset.tabPanel !== activeTab;
    });
    document.querySelectorAll('[data-branch-tab]').forEach(btn => {
      const isActive = btn.dataset.branchTab === activeTab;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
    });
    try { localStorage.setItem(tabStorageKey, activeTab); } catch (_) {}
  }
  document.querySelectorAll('[data-branch-tab]').forEach(btn => {
    btn.addEventListener('click', () => switchBranchTab(btn.dataset.branchTab));
  });
  let storedTab = '';
  try { storedTab = localStorage.getItem(tabStorageKey) || ''; } catch (_) {}
  switchBranchTab(preferredInitialTab === 'settings' ? 'settings' : (storedTab || 'orders'));
</script>
{% endif %}
</html>
"""


@branch_admin_bp.route('/b/<slug>/admin', methods=['GET', 'POST'])
def branch_admin(slug):
    if not is_valid_slug(slug):
        return "Not found", 404
    branch = get_branch_by_slug(slug)
    if not branch or not branch.active:
        return "Branch not found or inactive.", 404

    # 登出
    if request.args.get('action') == 'logout':
        session.pop('branch_admin_slug', None)
        session.pop('branch_admin_id', None)
        return redirect(f'/b/{slug}/admin')

    # 登录
    if request.method == 'POST' and request.form.get('action') == 'login':
        pwd = request.form.get('password', '')
        b = verify_branch_password(slug, pwd)
        if b:
            session['branch_admin_slug'] = slug
            session['branch_admin_id'] = b.id
            session['branch_last_activity'] = datetime.utcnow().timestamp()
            return redirect(f'/b/{slug}/admin')
        return render_template_string(BRANCH_TEMPLATE, logged_in=False, branch=branch, error='密码错误')

    # 未登录
    if session.get('branch_admin_slug') != slug:
        return render_template_string(BRANCH_TEMPLATE, logged_in=False, branch=branch, error=None)

    save_message = None
    save_error = None
    if request.method == 'POST' and request.form.get('action') == 'update_shoplazza_settings':
        if branch.branch_type != 'shoplazza':
            save_error = '当前分部不是店匠分部，不能修改店匠结账配置。'
        else:
            try:
                from shoplazza_client import parse_shoplazza_form, apply_shoplazza_fields

                parsed = parse_shoplazza_form(request.form)
                allowed = {
                    key: value
                    for key, value in parsed.items()
                    if key in SHOPLAZZA_BRANCH_SETTINGS_FIELDS
                }
                if request.form.get('settings_js_ready') != '1':
                    allowed['shipping_rules_json'] = branch.shipping_rules_json
                    allowed['discount_rules_json'] = branch.discount_rules_json
                apply_shoplazza_fields(branch, allowed, update_token=False, sync_identity=False)
                branch.meta_pixel_id = _clean_pixel_setting(request.form.get('meta_pixel_id'), 80)
                branch.tiktok_pixel_id = _clean_pixel_setting(request.form.get('tiktok_pixel_id'), 80)
                branch.google_tag_id = _clean_pixel_setting(request.form.get('google_tag_id'), 80)
                branch.google_ads_send_to = _clean_pixel_setting(request.form.get('google_ads_send_to'), 160)
                db.session.commit()
                save_message = '店匠结账运营配置已保存。'
            except ValueError as exc:
                db.session.rollback()
                save_error = str(exc)
            except Exception:
                db.session.rollback()
                save_error = '保存失败，请稍后再试。'

    # ===== 已登录：看自己的订单（含高级筛选） =====
    try:
        page = max(1, int(request.args.get('page', 1) or 1))
    except (ValueError, TypeError):
        page = 1
    per_page = 20
    search = (request.args.get('search') or '').strip()
    status_filter = (request.args.get('status') or '').strip().upper()
    last4 = (request.args.get('last4') or '').strip()
    email = (request.args.get('email') or '').strip()
    start_date = (request.args.get('start_date') or '').strip()
    end_date = (request.args.get('end_date') or '').strip()
    min_amount = (request.args.get('min_amount') or '').strip()
    max_amount = (request.args.get('max_amount') or '').strip()

    q = PaymentOrder.query.filter(PaymentOrder.branch_id == branch.id)
    if search:
        q = q.filter(PaymentOrder.merchant_order_id.ilike(f'%{search}%'))
    if status_filter:
        q = q.filter(PaymentOrder.status == status_filter)
    if last4:
        digits = ''.join(c for c in last4 if c.isdigit())[-4:]
        if digits:
            q = q.filter(PaymentOrder.card_last4 == digits)
    if email:
        q = q.filter(PaymentOrder.customer_email.ilike(f'%{email}%'))
    # 日期范围
    try:
        if start_date:
            sd = datetime.strptime(start_date, '%Y-%m-%d')
            q = q.filter(PaymentOrder.created_at >= sd)
        if end_date:
            from datetime import timedelta as _td
            ed = datetime.strptime(end_date, '%Y-%m-%d')
            q = q.filter(PaymentOrder.created_at < ed + _td(days=1))
    except ValueError:
        pass
    # 金额范围（分部只看 base，所以筛选也基于 base）
    base_col = func.coalesce(PaymentOrder.base_amount_cents, PaymentOrder.amount_cents)
    def _to_cents(s):
        try:
            v = float(s)
            if not (v == v) or v in (float('inf'), float('-inf')):  # NaN/Inf
                return None
            return max(0, min(10**12, int(v * 100)))
        except (ValueError, TypeError, OverflowError):
            return None
    mn, mx = _to_cents(min_amount), _to_cents(max_amount)
    if mn is not None:
        q = q.filter(base_col >= mn)
    if mx is not None:
        q = q.filter(base_col <= mx)

    total = q.count()
    total_pages = max(1, (total + per_page - 1) // per_page)
    orders = q.order_by(PaymentOrder.created_at.desc()).offset((page - 1) * per_page).limit(per_page).all()

    from urllib.parse import urlencode
    filter_qs = urlencode({k: v for k, v in {
        'search': search, 'status': status_filter, 'last4': last4, 'email': email,
        'start_date': start_date, 'end_date': end_date,
        'min_amount': min_amount, 'max_amount': max_amount,
    }.items() if v})

    # 统计（基于当前筛选结果；q 已含所有筛选 + branch_id 隔离）
    base_col_sum = func.sum(func.coalesce(PaymentOrder.base_amount_cents, PaymentOrder.amount_cents))
    success_count = q.with_entities(func.count(PaymentOrder.id)).filter(PaymentOrder.status == 'SUCCEEDED').scalar() or 0
    success_amount = q.with_entities(base_col_sum).filter(PaymentOrder.status == 'SUCCEEDED').scalar() or 0
    failed_amount = q.with_entities(base_col_sum).filter(
        PaymentOrder.status.in_(['FAILED', 'CARD_DECLINED', 'VALIDATION_ERROR'])
    ).scalar() or 0
    stats = {
        'total': total,
        'success_amount': (success_amount or 0) / 100,
        'failed_amount': (failed_amount or 0) / 100,
        'success_rate': round(success_count / total * 100, 1) if total else 0,
    }
    shipping_rules = _json_list(branch.shipping_rules_json)
    discount_rules = _json_list(branch.discount_rules_json)

    return render_template_string(
        BRANCH_TEMPLATE,
        logged_in=True, branch=branch, orders=orders, stats=stats,
        page=page, total_pages=total_pages, total=total,
        search=search, status_filter=status_filter,
        last4=last4, email=email,
        start_date=start_date, end_date=end_date,
        min_amount=min_amount, max_amount=max_amount,
        filter_qs=filter_qs,
        save_message=save_message, save_error=save_error,
        shipping_rules=shipping_rules, discount_rules=discount_rules,
    )
