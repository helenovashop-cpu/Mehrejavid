<?php
/**
 * donate.php — online donations through the Tcart (تیکارت) gateway.
 *
 * Self-contained on purpose: it shares the database, the session and
 * config.php with api.php but does not need any change in api.php, so it can
 * be uploaded next to an already-running site.
 *
 * Public actions : init, start, status, callback (server-to-server)
 * Admin actions  : admin_report, admin_recheck
 *
 * How a payment is confirmed:
 *   1. `start` creates an invoice at Tcart and sends the donor to payment_url.
 *   2. Tcart tells us about the payment (signed callback) and/or the donor
 *      comes back to donate.html. NEITHER is trusted by itself: each one only
 *      makes us ask Tcart for the invoice again with our own API key, and the
 *      invoice number, our own order id, the status and the exact amount must
 *      all match what we stored.
 *   3. The donation is then booked exactly once (income transaction + donor +
 *      invoice number), inside one database transaction.
 * Sandbox payments are never booked in the accounting ledger.
 */
declare(strict_types=1);

const TCART_DEFAULT_BASE = 'https://tcartt.com';
const DONATE_MIN_TOMAN = 10000;
const DONATE_MAX_TOMAN = 500000000;
const DONATE_EXPIRES_MINUTES = 60;
const DONATE_POLL_GAP_SECONDS = 5; // never ask Tcart about the same invoice more often than this

class GatewayException extends RuntimeException {}

// ---------------------------------------------------------------------
// Configuration and database
// ---------------------------------------------------------------------
function donateConfig(): array {
  static $cfg = null;
  if ($cfg === null) {
    $file = __DIR__ . '/config.php';
    $all = is_file($file) ? (require $file) : [];
    if (!is_array($all)) $all = [];
    $cfg = [
      'api_key' => trim((string) ($all['tcart_api_key'] ?? '')),
      'callback_secret' => trim((string) ($all['tcart_callback_secret'] ?? '')),
      'sandbox' => (bool) ($all['tcart_sandbox'] ?? false),
      'base' => rtrim((string) ($all['tcart_base_url'] ?? '') ?: TCART_DEFAULT_BASE, '/'),
      'site_url' => rtrim((string) ($all['site_url'] ?? ''), '/'),
    ];
  }
  return $cfg;
}

function donateDb(): PDO {
  $path = __DIR__ . '/data/app.sqlite';
  if (!is_file($path)) throw new RuntimeException('Database not found; open the site once so api.php creates it.');
  $pdo = new PDO('sqlite:' . $path);
  $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
  $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
  $pdo->exec('PRAGMA busy_timeout = 8000');
  $pdo->exec("CREATE TABLE IF NOT EXISTS donation_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL UNIQUE,
    is_test INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'creating' CHECK (status IN ('creating','pending','paid','expired','cancelled','error')),
    amount INTEGER NOT NULL,
    platform_fee INTEGER NOT NULL DEFAULT 0,
    payable INTEGER,
    donor_name TEXT,
    donor_phone TEXT,
    note TEXT,
    gateway_invoice_id INTEGER,
    tracking_code TEXT,
    payment_url TEXT,
    invoice_seq INTEGER UNIQUE,
    invoice_no TEXT,
    accounting_transaction_id INTEGER,
    last_checked_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    paid_at TEXT
  )");
  $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_donpay_gateway ON donation_payments(is_test, gateway_invoice_id)');
  $pdo->exec('CREATE INDEX IF NOT EXISTS idx_donpay_created ON donation_payments(created_at)');
  return $pdo;
}

function donateLog(string $message): void {
  $dir = __DIR__ . '/logs';
  if (is_dir($dir)) @file_put_contents($dir . '/errors.log', '[' . gmdate('Y-m-d H:i:s') . '] [DONATE] ' . $message . "\n", FILE_APPEND | LOCK_EX);
  else error_log('[donate] ' . $message);
}

// ---------------------------------------------------------------------
// Tcart client
// ---------------------------------------------------------------------
/** Calls the Partner API. $path starts with /invoices. Throws GatewayException on anything but a clean success. */
function tcartCall(string $method, string $path, ?array $body = null): array {
  $cfg = donateConfig();
  if ($cfg['api_key'] === '') throw new GatewayException('کلید درگاه تنظیم نشده است.');
  $url = $cfg['base'] . ($cfg['sandbox'] ? '/api/sandbox/v1' : '/api/v1') . $path;
  $headers = ['X-API-Key: ' . $cfg['api_key'], 'Accept: application/json'];
  $opts = [
    CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method,
    CURLOPT_TIMEOUT => 20, CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
    CURLOPT_FOLLOWLOCATION => false, CURLOPT_SSL_VERIFYPEER => true,
  ];
  if ($body !== null) {
    $headers[] = 'Content-Type: application/json';
    $opts[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
  }
  $opts[CURLOPT_HTTPHEADER] = $headers;

  // The host's DNS sometimes stalls. Retry only when no connection was ever made, so an invoice
  // can never be created twice. The second try uses the last address that worked; the TLS
  // certificate is still checked against the host name.
  $host = (string) parse_url($cfg['base'], PHP_URL_HOST);
  $port = parse_url($cfg['base'], PHP_URL_PORT) ?: (parse_url($cfg['base'], PHP_URL_SCHEME) === 'http' ? 80 : 443);
  $ipFile = __DIR__ . '/data/tcart-address.txt';
  $knownIp = is_file($ipFile) ? trim((string) @file_get_contents($ipFile)) : '';
  foreach ([4, 4, 8] as $try => $wait) {
    $ch = curl_init($url);
    curl_setopt_array($ch, $opts + [CURLOPT_CONNECTTIMEOUT => $wait]);
    if ($try === 1 && filter_var($knownIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) curl_setopt($ch, CURLOPT_RESOLVE, ["$host:$port:$knownIp"]);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $connected = curl_getinfo($ch, CURLINFO_CONNECT_TIME) > 0;
    $ip = (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP);
    $err = curl_error($ch);
    curl_close($ch);
    if ($raw !== false || $connected) break;
    donateLog('try ' . ($try + 1) . ' did not connect: ' . $err);
  }
  if ($raw === false) throw new GatewayException('اتصال به تیکارت برقرار نشد: ' . $err);
  if ($ip !== '' && $ip !== $knownIp) @file_put_contents($ipFile, $ip, LOCK_EX);
  $data = json_decode((string) $raw, true);
  if ($code < 200 || $code >= 300 || !is_array($data) || ($data['ok'] ?? true) === false) {
    $why = is_array($data) && is_string($data['error'] ?? null) ? $data['error'] : 'پاسخ نامعتبر';
    throw new GatewayException("تیکارت ($code): $why");
  }
  return $data;
}

/** Python's json.dumps(sort_keys=True, ensure_ascii=False, separators=(",", ":")) — what Tcart signs. */
function canonicalJson(string $raw): ?string {
  $value = json_decode($raw, false, 64, JSON_BIGINT_AS_STRING);
  if (!is_object($value)) return null;
  $sort = function ($v) use (&$sort) {
    if (is_array($v)) return array_map($sort, $v);
    if (!is_object($v)) return $v;
    $a = get_object_vars($v);
    ksort($a, SORT_STRING);
    return (object) array_map($sort, $a);
  };
  $json = json_encode($sort($value), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS | JSON_PRESERVE_ZERO_FRACTION);
  return $json === false ? null : $json;
}

function callbackSignatureValid(string $raw, string $header, string $secret): bool {
  $body = canonicalJson($raw);
  return $secret !== '' && $body !== null
    && hash_equals('sha256=' . hash_hmac('sha256', $body, $secret), $header);
}

// ---------------------------------------------------------------------
// Payment state
// ---------------------------------------------------------------------
function donationBy(PDO $pdo, string $column, $value): ?array {
  $st = $pdo->prepare("SELECT * FROM donation_payments WHERE $column = ?");
  $st->execute([$value]);
  return $st->fetch() ?: null;
}

function jalaliYear(DateTimeImmutable $d): int {
  // Nowruz falls on 20 or 21 March; for an invoice prefix the 21st is close enough.
  $y = (int) $d->format('Y');
  return ((int) $d->format('nd')) >= 321 ? $y - 621 : $y - 622;
}

/**
 * Asks Tcart for the current state of one invoice and applies it. Safe to
 * call any number of times, from the callback, the donor's page or the admin.
 */
function refreshDonation(PDO $pdo, array $d, bool $force = false): array {
  if ($d['status'] === 'paid' || !$d['gateway_invoice_id']) return $d;
  if ((bool) $d['is_test'] !== donateConfig()['sandbox']) return $d; // made in the other environment
  // Claim the check atomically, so parallel page polls do not all hit Tcart.
  $gap = $force ? 0 : DONATE_POLL_GAP_SECONDS;
  $claim = $pdo->prepare('UPDATE donation_payments SET last_checked_at = ? WHERE id = ? AND last_checked_at <= ?');
  $claim->execute([time(), $d['id'], time() - $gap]);
  if ($claim->rowCount() === 0) return donationBy($pdo, 'id', $d['id']) ?? $d;

  $inv = tcartCall('GET', '/invoices/' . (int) $d['gateway_invoice_id']);
  $status = (string) ($inv['status'] ?? '');
  if ($status === 'paid') {
    $matches = (int) ($inv['invoice_id'] ?? 0) === (int) $d['gateway_invoice_id']
      && (string) ($inv['external_order_id'] ?? '') === $d['token']
      && (int) ($inv['unique_amount_toman'] ?? 0) === (int) $d['payable']
      && (bool) ($inv['sandbox'] ?? false) === (bool) $d['is_test'];
    if (!$matches) {
      donateLog('paid invoice does not match stored donation #' . $d['id']);
      $pdo->prepare("UPDATE donation_payments SET last_error = ? WHERE id = ? AND status != 'paid'")
        ->execute(['اطلاعات پرداخت با فاکتور ثبت‌شده یکی نیست؛ در پنل تیکارت بررسی شود.', $d['id']]);
    } else {
      bookPaidDonation($pdo, (int) $d['id']);
    }
  } elseif (in_array($status, ['pending', 'expired', 'cancelled'], true)) {
    $pdo->prepare("UPDATE donation_payments SET status = ?, last_error = NULL WHERE id = ? AND status != 'paid'")->execute([$status, $d['id']]);
  }
  return donationBy($pdo, 'id', $d['id']) ?? $d;
}

/** Marks a verified donation as paid and books it once: invoice number, donor, income transaction. */
function bookPaidDonation(PDO $pdo, int $id): void {
  $pdo->exec('BEGIN IMMEDIATE'); // take the write lock first: a second caller waits, then sees 'paid'
  try {
    $d = donationBy($pdo, 'id', $id);
    if (!$d || $d['status'] === 'paid') { $pdo->exec('COMMIT'); return; }
    $now = new DateTimeImmutable('now', new DateTimeZone('Asia/Tehran'));
    $nowUtc = gmdate('c');
    $seq = null; $no = null; $txId = null;

    if (!$d['is_test']) {
      $seq = 1 + (int) $pdo->query('SELECT COALESCE(MAX(invoice_seq), 0) FROM donation_payments')->fetchColumn();
      $no = sprintf('MJ-%d-%05d', jalaliYear($now), $seq);
      $donorId = donorForDonation($pdo, $d, $nowUtc);
      $cat = $pdo->query("SELECT id FROM accounting_categories WHERE type = 'income' AND name = 'کمک نقدی خیرین' LIMIT 1")->fetchColumn();
      $fund = $pdo->query("SELECT id FROM accounting_bank_accounts WHERE name = 'صندوق' LIMIT 1")->fetchColumn();
      // The donor pays `payable`, of which `platform_fee` is Tcart's; the rest is the charity's income.
      $pdo->prepare('INSERT INTO accounting_transactions
        (type, category_id, bank_account_id, amount, description, transaction_date, payment_method, donor_name, donor_id, admin_username, created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)')->execute([
          'income', $cat ?: null, $fund ?: null, (int) $d['payable'] - (int) $d['platform_fee'],
          "کمک آنلاین — فاکتور $no — پیگیری تیکارت {$d['tracking_code']}",
          $now->format('Y-m-d'), 'online', $d['donor_name'], $donorId, 'online_gateway', $nowUtc,
        ]);
      $txId = (int) $pdo->lastInsertId();
      $pdo->prepare('INSERT INTO audit_log (admin_username, action, target_id, detail, created_at) VALUES (?,?,?,?,?)')
        ->execute(['online_gateway', 'donation_paid', (string) $txId, "$no — {$d['payable']}", $nowUtc]);
    }
    $pdo->prepare("UPDATE donation_payments SET status = 'paid', paid_at = ?, invoice_seq = ?, invoice_no = ?, accounting_transaction_id = ?, last_error = NULL WHERE id = ?")
      ->execute([$nowUtc, $seq, $no, $txId, $id]);
    $pdo->exec('COMMIT');
  } catch (Throwable $e) {
    $pdo->exec('ROLLBACK');
    throw $e;
  }
}

/** Finds the donor by phone, then by name; donors who left both empty share one "anonymous" record. */
function donorForDonation(PDO $pdo, array $d, string $now): int {
  $name = $d['donor_name'] ?: 'خیر ناشناس (پرداخت آنلاین)';
  if ($d['donor_phone']) {
    $st = $pdo->prepare('SELECT id FROM donors WHERE phone = ? ORDER BY id LIMIT 1');
    $st->execute([$d['donor_phone']]);
  } else {
    $st = $pdo->prepare('SELECT id FROM donors WHERE name = ? ORDER BY id LIMIT 1');
    $st->execute([$name]);
  }
  $id = $st->fetchColumn();
  if ($id) return (int) $id;
  $pdo->prepare('INSERT INTO donors (name, phone, donor_type, created_at) VALUES (?,?,?,?)')
    ->execute([$name, $d['donor_phone'], 'individual', $now]);
  return (int) $pdo->lastInsertId();
}

/** What the holder of a receipt link may see. The phone number is never included. */
function publicDonation(array $d): array {
  return [
    'token' => $d['token'], 'status' => $d['status'], 'test' => (bool) $d['is_test'],
    'amount' => (int) $d['amount'], 'fee' => (int) $d['platform_fee'], 'payable' => (int) $d['payable'],
    'name' => $d['donor_name'], 'note' => $d['note'],
    'invoiceNo' => $d['invoice_no'], 'trackingCode' => $d['tracking_code'],
    'paymentUrl' => $d['status'] === 'pending' ? $d['payment_url'] : null,
    'createdAt' => $d['created_at'], 'paidAt' => $d['paid_at'],
  ];
}

if (defined('DONATE_LIB')) return; // tests load the functions above without running a request

// ---------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------
ini_set('display_errors', '0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'");

function reply(array $data, int $code = 200): void {
  http_response_code($code);
  echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
  exit;
}
function refuse(string $message, int $code = 400): void { reply(['ok' => false, 'error' => $message], $code); }

set_exception_handler(function (Throwable $e) {
  donateLog($e->getMessage() . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
  if ($e instanceof GatewayException) refuse('ارتباط با درگاه برقرار نشد. لطفاً چند دقیقه دیگر دوباره تلاش کنید.', 502);
  refuse('خطایی در سرور رخ داد. لطفاً دوباره تلاش کنید.', 500);
});

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

function siteUrl(): string {
  global $isHttps;
  $cfg = donateConfig();
  if ($cfg['site_url'] !== '') return $cfg['site_url'];
  $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
  return ($isHttps ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . $dir;
}

function field(string $key, int $max): string {
  $v = $_POST[$key] ?? '';
  if (!is_string($v)) refuse('ورودی نامعتبر است.');
  $v = trim(preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $v) ?? '');
  if (mb_strlen($v) > $max) refuse('متن واردشده بیش از حد طولانی است.');
  return $v;
}

function latinDigits(string $s): string {
  return strtr($s, array_combine(
    ['۰','۱','۲','۳','۴','۵','۶','۷','۸','۹','٠','١','٢','٣','٤','٥','٦','٧','٨','٩'],
    ['0','1','2','3','4','5','6','7','8','9','0','1','2','3','4','5','6','7','8','9']
  ));
}

function allowRate(PDO $pdo, string $scope, int $max, int $window): bool {
  $now = time();
  $pdo->prepare('INSERT INTO rate_limits (scope, identifier, window_start, count) VALUES (?,?,?,1)
    ON CONFLICT(scope, identifier) DO UPDATE SET
      count = CASE WHEN window_start < ? THEN 1 ELSE count + 1 END,
      window_start = CASE WHEN window_start < ? THEN ? ELSE window_start END')
    ->execute([$scope, $_SERVER['REMOTE_ADDR'] ?? 'unknown', $now, $now - $window, $now - $window, $now]);
  $st = $pdo->prepare('SELECT count FROM rate_limits WHERE scope = ? AND identifier = ?');
  $st->execute([$scope, $_SERVER['REMOTE_ADDR'] ?? 'unknown']);
  return (int) $st->fetchColumn() <= $max;
}

$action = $_POST['action'] ?? $_GET['action'] ?? '';
$isPost = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
$pdo = donateDb();

// -- Tcart → our server. No session, no CSRF: the signature is the authentication. --
if ($action === 'callback') {
  if (!$isPost) refuse('Method not allowed', 405);
  $raw = (string) file_get_contents('php://input', false, null, 0, 65536);
  if (!callbackSignatureValid($raw, (string) ($_SERVER['HTTP_X_RESID_SIGNATURE'] ?? ''), donateConfig()['callback_secret'])) {
    donateLog('callback with a missing or invalid signature refused');
    refuse('Invalid signature', 401);
  }
  $event = json_decode($raw, true);
  $d = donationBy($pdo, 'token', (string) ($event['external_order_id'] ?? ''));
  if (!$d) refuse('Unknown order', 404);
  if (($event['event'] ?? '') !== 'payment.confirmed' || ($event['status'] ?? '') !== 'paid'
    || (int) ($event['invoice_id'] ?? 0) !== (int) $d['gateway_invoice_id']
    || (int) ($event['amount_toman'] ?? 0) !== (int) $d['payable']) refuse('Event does not match the order', 422);
  $d = refreshDonation($pdo, $d, true);
  if ($d['status'] !== 'paid') refuse('Not confirmed yet', 503); // lets the sender retry
  reply(['ok' => true]);
}

session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $isHttps]);
session_name('mj_session'); // same session as api.php
session_start();

function needCsrf(): void {
  $t = $_POST['csrf'] ?? '';
  if (empty($_SESSION['csrf']) || !is_string($t) || !hash_equals($_SESSION['csrf'], $t)) refuse('نشست شما منقضی شده است، لطفاً صفحه را رفرش کنید.', 403);
}

function needAdmin(PDO $pdo): string {
  $u = (string) ($_SESSION['admin_user'] ?? '');
  $st = $pdo->prepare('SELECT 1 FROM admins WHERE username = ?');
  $st->execute([$u]);
  $limit = $pdo->query("SELECT value FROM settings WHERE key = 'session_timeout_minutes'")->fetchColumn();
  $limit = $limit === false ? 30 : (int) $limit;
  $last = (int) ($_SESSION['last_activity'] ?? 0); // 0 right after login, as in api.php
  $idle = $last > 0 ? time() - $last : 0;
  if ($u === '' || !$st->fetchColumn() || ($limit > 0 && $idle > $limit * 60)) refuse('ابتدا به عنوان مدیر وارد شوید.', 401);
  $_SESSION['last_activity'] = time();
  return $u;
}

switch ($action) {
  case 'init': {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    $cfg = donateConfig();
    reply(['ok' => true, 'csrf' => $_SESSION['csrf'], 'ready' => $cfg['api_key'] !== '', 'test' => $cfg['sandbox'],
      'min' => DONATE_MIN_TOMAN, 'max' => DONATE_MAX_TOMAN]);
  }

  case 'start': {
    if (!$isPost) refuse('Method not allowed', 405);
    needCsrf();
    $cfg = donateConfig();
    if ($cfg['api_key'] === '') refuse('پرداخت آنلاین هنوز فعال نشده است.', 503);
    $rawAmount = latinDigits(field('amount', 15));
    if (!ctype_digit($rawAmount)) refuse('مبلغ را به عدد وارد کنید.');
    $amount = (int) $rawAmount;
    if ($amount < DONATE_MIN_TOMAN) refuse('حداقل مبلغ ۱۰٬۰۰۰ تومان است.');
    if ($amount > DONATE_MAX_TOMAN) refuse('حداکثر مبلغ هر پرداخت ۵۰۰٬۰۰۰٬۰۰۰ تومان است.');
    $name = field('name', 80);
    $phone = latinDigits(field('phone', 20));
    if ($phone !== '' && !preg_match('/^09\d{9}$/', $phone)) refuse('شماره موبایل باید ۱۱ رقم باشد و با ۰۹ شروع شود.');
    $note = field('note', 200);
    if (!allowRate($pdo, 'donate_start', 20, 600)) refuse('تعداد درخواست‌ها زیاد است. چند دقیقه دیگر دوباره تلاش کنید.', 429);

    $token = bin2hex(random_bytes(16));
    $pdo->prepare('INSERT INTO donation_payments (token, is_test, amount, donor_name, donor_phone, note, created_at) VALUES (?,?,?,?,?,?,?)')
      ->execute([$token, (int) $cfg['sandbox'], $amount, $name ?: null, $phone ?: null, $note ?: null, gmdate('c')]);
    $id = (int) $pdo->lastInsertId();
    try {
      $inv = tcartCall('POST', '/invoices', [
        'amount_toman' => $amount,
        'title' => 'کمک به بیماران نیازمند — مهر جاوید',
        'external_order_id' => $token,
        'return_url' => siteUrl() . '/donate.html?r=' . $token,
        'callback_url' => siteUrl() . '/donate.php?action=callback',
        'expires_minutes' => DONATE_EXPIRES_MINUTES,
      ]);
      $url = (string) ($inv['payment_url'] ?? '');
      $payable = (int) ($inv['unique_amount_toman'] ?? 0);
      $fee = max(0, (int) ($inv['platform_fee_toman'] ?? 0));
      $sameHost = parse_url($url, PHP_URL_HOST) === parse_url($cfg['base'], PHP_URL_HOST) && parse_url($url, PHP_URL_SCHEME) === parse_url($cfg['base'], PHP_URL_SCHEME);
      if ((int) ($inv['invoice_id'] ?? 0) <= 0 || !$sameHost || $payable < $amount || $payable <= $fee || (bool) ($inv['sandbox'] ?? false) !== $cfg['sandbox'])
        throw new GatewayException('پاسخ ساخت فاکتور کامل نیست.');
    } catch (GatewayException $e) {
      $pdo->prepare("UPDATE donation_payments SET status = 'error', last_error = ? WHERE id = ?")->execute([mb_substr($e->getMessage(), 0, 300), $id]);
      throw $e;
    }
    $pdo->prepare("UPDATE donation_payments SET status = 'pending', gateway_invoice_id = ?, tracking_code = ?, payment_url = ?, payable = ?, platform_fee = ? WHERE id = ?")
      ->execute([(int) $inv['invoice_id'], (string) ($inv['tracking_code'] ?? ''), $url, $payable, $fee, $id]);
    reply(['ok' => true, 'token' => $token, 'paymentUrl' => $url]);
  }

  case 'status': {
    $token = (string) ($_POST['token'] ?? '');
    $d = preg_match('/^[0-9a-f]{32}$/', $token) ? donationBy($pdo, 'token', $token) : null;
    if (!$d) refuse('این رسید پیدا نشد.', 404);
    try { $d = refreshDonation($pdo, $d); }
    catch (GatewayException $e) { donateLog($e->getMessage()); } // keep showing the last known state
    reply(['ok' => true, 'donation' => publicDonation($d)]);
  }

  case 'admin_report': {
    if (!$isPost) refuse('Method not allowed', 405);
    needAdmin($pdo);
    // Catch payments whose callback never arrived and whose donor closed the page.
    $open = $pdo->prepare("SELECT * FROM donation_payments WHERE status = 'pending' AND last_checked_at < ? AND created_at > ? ORDER BY last_checked_at LIMIT 3");
    $open->execute([time() - 60, gmdate('c', time() - 2 * 86400)]);
    foreach ($open->fetchAll() as $row) {
      try { refreshDonation($pdo, $row); } catch (GatewayException $e) { donateLog($e->getMessage()); break; }
    }
    $days = (int) ($_POST['days'] ?? 0);
    $since = '';
    if ($days > 0) {
      $since = (new DateTimeImmutable('today', new DateTimeZone('Asia/Tehran')))->modify('-' . (min($days, 3660) - 1) . ' days')
        ->setTimezone(new DateTimeZone('UTC'))->format('c');
    }
    $st = $pdo->prepare('SELECT * FROM donation_payments WHERE COALESCE(paid_at, created_at) >= ? ORDER BY id DESC LIMIT 2000');
    $st->execute([$since]);
    $items = array_map(fn($d) => publicDonation($d) + [
      'id' => (int) $d['id'], 'phone' => $d['donor_phone'], 'error' => $d['last_error'], 'accountingId' => $d['accounting_transaction_id'],
    ], $st->fetchAll());
    $sum = $pdo->prepare("SELECT COUNT(*) AS n, COALESCE(SUM(payable),0) AS paid, COALESCE(SUM(platform_fee),0) AS fee
      FROM donation_payments WHERE status = 'paid' AND is_test = 0 AND paid_at >= ?");
    $sum->execute([$since]);
    $s = $sum->fetch();
    reply(['ok' => true, 'items' => $items, 'ready' => donateConfig()['api_key'] !== '', 'test' => donateConfig()['sandbox'],
      'callbackReady' => donateConfig()['callback_secret'] !== '',
      'summary' => ['count' => (int) $s['n'], 'paid' => (int) $s['paid'], 'fee' => (int) $s['fee'], 'net' => $s['paid'] - $s['fee']]]);
  }

  case 'admin_recheck': {
    if (!$isPost) refuse('Method not allowed', 405);
    needAdmin($pdo);
    needCsrf();
    $d = donationBy($pdo, 'id', (int) ($_POST['id'] ?? 0));
    if (!$d) refuse('این پرداخت پیدا نشد.', 404);
    reply(['ok' => true, 'donation' => publicDonation(refreshDonation($pdo, $d, true))]);
  }
}
refuse('درخواست نامعتبر است.', 404);
