/**
 * donations-admin.js — adds the «پرداخت‌های آنلاین» tab to the admin panel.
 *
 * Loaded by one <script> line in index.html and otherwise independent of it:
 * it waits for the panel's tab bar (.admin-tabs) to appear, adds its own tab
 * and shows the report in place of the current tab's content. Data comes from
 * donate.php, which checks the admin session itself.
 */
(() => {
  const STATUS = { creating: 'نیمه‌کاره', pending: 'منتظر واریز', paid: 'پرداخت‌شده', expired: 'منقضی', cancelled: 'لغوشده', error: 'خطای درگاه' };
  const PERIODS = [[1, 'امروز'], [7, '۷ روز'], [30, '۳۰ روز'], [365, 'یک سال'], [0, 'همه']];
  const view = { open: false, days: 30, status: 'paid', query: '', data: null, error: '' };
  let host = null, request = 0;

  const fa = n => Number(n).toLocaleString('fa-IR');
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const latin = s => String(s ?? '').replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d));
  const when = iso => new Intl.DateTimeFormat('fa-IR-u-ca-persian', { timeZone: 'Asia/Tehran', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(iso));

  const css = document.createElement('style');
  css.textContent = `
    .dp-off{display:none!important}
    #dp-panel h2{margin:0 0 14px;font-size:20px}
    .dp-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 14px}
    .dp-bar .grow{flex:1 1 200px;min-width:0}
    .dp-pill{border:1.5px solid var(--border);background:var(--surface);color:var(--text);border-radius:99px;padding:6px 14px;font:inherit;font-size:13px;cursor:pointer}
    .dp-pill[aria-pressed=true]{background:var(--primary-dark);border-color:var(--primary-dark);color:var(--surface)}
    .dp-in{border:1.5px solid var(--field-border);background:var(--surface);color:var(--text);border-radius:12px;padding:8px 12px;font:inherit;font-size:13.5px;width:100%}
    .dp-sum{display:flex;flex-wrap:wrap;gap:10px 40px;align-items:end;padding:20px 22px;margin-bottom:14px}
    .dp-sum b{display:block;font-size:19px;color:var(--text)}
    .dp-sum div:first-child b{font-size:28px;color:var(--primary-dark)}
    .dp-sum span,.dp-sub{font-size:12.5px;color:var(--text-muted)}
    .dp-note{padding:12px 16px;border-radius:14px;background:var(--success-bg);font-size:13.5px;margin-bottom:12px}
    .dp-note.bad{background:var(--danger-bg);color:var(--danger)}
    .dp-item{display:grid;grid-template-columns:1.1fr 1.4fr 1.4fr 100px;gap:6px 16px;align-items:center;padding:14px 18px;border-bottom:1px solid var(--border);font-size:13.5px}
    .dp-item:last-child{border-bottom:0}
    .dp-item strong{font-size:15px}
    .dp-tag{display:inline-block;border-radius:99px;padding:1px 10px;font-size:12px;background:var(--bg);color:var(--text-muted)}
    .dp-tag.paid{background:var(--success-bg);color:var(--primary-dark);font-weight:700}
    .dp-act{display:flex;gap:6px;justify-content:flex-end}
    .dp-empty{padding:36px 18px;text-align:center;color:var(--text-muted)}
    @media(max-width:720px){.admin-tabs{overflow-x:auto}.admin-tab{flex:none;white-space:nowrap}.dp-item{grid-template-columns:1fr 1fr}.dp-act{justify-content:flex-start}}
    @media print{.dp-bar,.dp-act,.dp-note{display:none!important}}`;
  document.head.append(css);

  async function api(action, params = {}) {
    const res = await fetch('donate.php', { method: 'POST', body: new URLSearchParams({ action, ...params }) });
    const data = await res.json().catch(() => ({ ok: false, error: 'پاسخ سرور خوانا نبود.' }));
    if (!data.ok) throw new Error(data.error);
    return data;
  }

  async function load() {
    const mine = ++request;
    view.error = '';
    try { const data = await api('admin_report', { days: view.days }); if (mine !== request) return; view.data = data; }
    catch (e) { if (mine !== request) return; view.error = e.message; view.data = null; }
    draw();
  }

  function rows() {
    const q = latin(view.query).trim().toLowerCase();
    return (view.data?.items || []).filter(d => (view.status === 'all' || d.status === view.status)
      && (!q || [d.name, d.phone, d.invoiceNo, d.trackingCode, d.note, d.payable, d.amount].some(v => latin(v).toLowerCase().includes(q))));
  }

  function listHtml() {
    if (view.error) return `<div class="dp-empty">${esc(view.error)}<br><button type="button" class="btn-outline" data-do="reload" style="margin-top:10px">تلاش دوباره</button></div>`;
    if (!view.data) return '<div class="dp-empty">در حال دریافت پرداخت‌ها</div>';
    const items = rows();
    if (!items.length) return `<div class="dp-empty">${view.query ? 'چیزی با این جستجو پیدا نشد.' : 'در این بازه پرداختی با این وضعیت نیست.'}</div>`;
    return items.map(d => `<div class="dp-item">
      <div><strong>${fa(d.payable || d.amount)}</strong> تومان<div class="dp-sub">${d.status === 'paid' ? `سهم تیکارت ${fa(d.fee)}` : `مبلغ انتخابی ${fa(d.amount)}`}</div></div>
      <div>${esc(d.name || 'خیر ناشناس')}<div class="dp-sub">${esc(d.phone || 'بدون شماره')}${d.note ? ' · به نیتِ ' + esc(d.note) : ''}</div></div>
      <div><span class="dp-tag ${esc(d.status)}">${STATUS[d.status] || esc(d.status)}</span>${d.test ? ' <span class="dp-tag">آزمایشی</span>' : ''}
        <div class="dp-sub">${when(d.paidAt || d.createdAt)}</div><div class="dp-sub">${esc([d.invoiceNo, d.trackingCode].filter(Boolean).join(' · '))}</div>
        ${d.error ? `<div class="dp-sub" style="color:var(--danger)">${esc(d.error)}</div>` : ''}</div>
      <div class="dp-act">${d.status === 'paid' ? `<a class="btn-outline" href="donate.html?r=${esc(d.token)}" target="_blank" rel="noopener">فاکتور</a>`
        : d.trackingCode ? `<button type="button" class="btn-outline" data-do="recheck" data-id="${Number(d.id)}">استعلام</button>` : ''}</div>
    </div>`).join('');
  }

  function draw() {
    if (!host) return;
    const s = view.data?.summary, d = view.data;
    host.querySelector('.dp-top').innerHTML = `
      ${d && !d.ready ? '<div class="dp-note bad">کلید تیکارت در config.php تنظیم نشده و پرداخت آنلاین غیرفعال است.</div>' : ''}
      ${d && d.test ? '<div class="dp-note">درگاه در حالت آزمایشی است. پرداخت‌های آزمایشی در جمع‌ها و حسابداری نمی‌آیند.</div>' : ''}
      ${d && d.ready && !d.callbackReady ? '<div class="dp-note">رمز امضای تیکارت تنظیم نشده است. پرداخت‌ها با استعلام تأیید می‌شوند، ولی ممکن است دیرتر دیده شوند.</div>' : ''}
      <div class="card dp-sum">
        <div><span>خالص دریافتی</span><b>${s ? fa(s.net) + ' تومان' : '—'}</b></div>
        <div><span>تعداد پرداخت</span><b>${s ? fa(s.count) : '—'}</b></div>
        <div><span>جمع واریز خیرین</span><b>${s ? fa(s.paid) : '—'}</b></div>
        <div><span>سهم تیکارت</span><b>${s ? fa(s.fee) : '—'}</b></div>
      </div>`;
    host.querySelectorAll('[data-days]').forEach(b => b.setAttribute('aria-pressed', Number(b.dataset.days) === view.days));
    host.querySelector('.dp-list').innerHTML = listHtml();
  }

  function exportCsv() {
    const items = rows();
    if (!items.length) return;
    // A leading = + - @ would run as a formula in Excel; phone numbers keep their leading zero as text.
    const cell = v => { let t = String(v ?? ''); if (/^[=+\-@\t\r]/.test(t)) t = "'" + t; return '"' + t.replace(/"/g, '""') + '"'; };
    const head = ['شماره فاکتور', 'وضعیت', 'تاریخ', 'نام', 'موبایل', 'به نیت', 'مبلغ انتخابی', 'مبلغ واریزی', 'سهم تیکارت', 'خالص', 'کد پیگیری', 'آزمایشی'];
    const lines = items.map(d => [d.invoiceNo, STATUS[d.status], when(d.paidAt || d.createdAt), d.name || 'خیر ناشناس', d.phone, d.note, d.amount, d.payable, d.fee, d.status === 'paid' ? d.payable - d.fee : '', d.trackingCode, d.test ? 'بله' : '']);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['\uFEFF' + [head, ...lines].map(r => r.map(cell).join(',')).join('\r\n')], { type: 'text/csv;charset=utf-8' }));
    a.download = 'online-payments.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }

  function build() {
    const box = document.createElement('div');
    box.id = 'dp-panel';
    box.innerHTML = `
      <h2>پرداخت‌های آنلاین خیرین</h2>
      <div class="dp-bar">${PERIODS.map(([d, t]) => `<button type="button" class="dp-pill" data-days="${d}">${t}</button>`).join('')}</div>
      <div class="dp-top"></div>
      <div class="dp-bar">
        <div class="grow"><input class="dp-in" type="search" aria-label="جستجو در پرداخت‌ها" placeholder="نام، موبایل، شماره فاکتور یا کد پیگیری" value="${esc(view.query)}"></div>
        <select class="dp-in" aria-label="وضعیت پرداخت" style="width:auto">${[['all', 'همهٔ وضعیت‌ها'], ...Object.entries(STATUS)].map(([k, t]) => `<option value="${k}" ${k === view.status ? 'selected' : ''}>${t}</option>`).join('')}</select>
        <button type="button" class="btn-outline" data-do="csv">خروجی اکسل</button>
        <button type="button" class="btn-outline" data-do="print">چاپ گزارش</button>
        <a class="btn-outline" href="donate.html" target="_blank" rel="noopener">صفحهٔ خیرین</a>
      </div>
      <div class="card dp-list" style="padding:0"></div>`;
    box.querySelector('input').oninput = e => { view.query = e.target.value; box.querySelector('.dp-list').innerHTML = listHtml(); };
    box.querySelector('select').onchange = e => { view.status = e.target.value; box.querySelector('.dp-list').innerHTML = listHtml(); };
    box.addEventListener('click', async e => {
      const b = e.target.closest('[data-days],[data-do]');
      if (!b) return;
      if (b.dataset.days) { view.days = Number(b.dataset.days); draw(); load(); }
      else if (b.dataset.do === 'reload') load();
      else if (b.dataset.do === 'csv') exportCsv();
      else if (b.dataset.do === 'print') print();
      else if (b.dataset.do === 'recheck') {
        b.disabled = true; b.textContent = 'در حال استعلام';
        try {
          const { csrf } = await api('init');
          const { donation } = await api('admin_recheck', { csrf, id: b.dataset.id });
          await load();
          alertLine(donation.status === 'paid' ? 'پرداخت تأیید و در حسابداری ثبت شد.' : `وضعیت در تیکارت: ${STATUS[donation.status]}`);
        } catch (err) { b.disabled = false; b.textContent = 'استعلام'; alertLine(err.message, true); }
      }
    });
    return box;
  }

  function alertLine(text, bad) {
    const n = document.createElement('div');
    n.className = 'dp-note' + (bad ? ' bad' : '');
    n.setAttribute('role', 'status');
    n.textContent = text;
    host?.querySelector('.dp-top').prepend(n);
  }

  function mount(tabs) {
    // Hide what belongs to the other tab; it comes back untouched when that tab is clicked.
    [...tabs.parentElement.children].forEach(c => { if (c !== tabs) c.classList.add('dp-off'); });
    tabs.querySelectorAll('.admin-tab').forEach(t => t.classList.toggle('active', t.id === 'dp-tab'));
    host = build();
    tabs.after(host);
    draw();
  }

  function unmount(tabs, clicked) {
    view.open = false;
    host?.remove(); host = null;
    tabs.parentElement.querySelectorAll('.dp-off').forEach(c => c.classList.remove('dp-off'));
    tabs.querySelectorAll('.admin-tab').forEach(t => t.classList.toggle('active', t === clicked));
  }

  function sync() {
    const tabs = document.querySelector('.admin-tabs');
    if (!tabs) { if (!document.querySelector('.dashboard-wrap')) { view.open = false; host = null; } return; }
    if (tabs.querySelector('#dp-tab')) return;
    const tab = document.createElement('button');
    tab.type = 'button'; tab.id = 'dp-tab'; tab.className = 'admin-tab'; tab.textContent = 'پرداخت‌های آنلاین';
    tab.onclick = () => { if (view.open) return; view.open = true; mount(tabs); load(); };
    tabs.append(tab);
    tabs.addEventListener('click', e => { const t = e.target.closest('.admin-tab'); if (t && t !== tab && view.open) unmount(tabs, t); }, true);
    if (view.open) mount(tabs); // the app re-rendered (a notification, theme change, …) while our tab was open
  }

  new MutationObserver(sync).observe(document.documentElement, { childList: true, subtree: true });
  sync();
})();
