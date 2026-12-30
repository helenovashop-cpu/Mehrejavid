<?php
/**
 * Online donation tests for donate.php — run with:  php tests/donation_test.php
 *
 * Copies api.php and donate.php into a throw-away directory and runs them on
 * PHP's built-in server, next to a small local stand-in for the Tcart API that
 * answers in the documented format. No network access and no real money; the
 * repository's own data/ directory is untouched.
 */
declare(strict_types=1);

$root = dirname(__DIR__);
$tmp = sys_get_temp_dir() . '/mj_test_' . bin2hex(random_bytes(4));
mkdir($tmp . '/site', 0770, true);
mkdir($tmp . '/tcart', 0770, true);
copy($root . '/api.php', $tmp . '/site/api.php');
copy($root . '/donate.php', $tmp . '/site/donate.php');
[$port, $tport] = [random_int(20000, 30000), random_int(30001, 40000)];
$adminPass = 'T3st-' . bin2hex(random_bytes(8));
$apiKey = 'k-' . bin2hex(random_bytes(6));
$secret = 's-' . bin2hex(random_bytes(6));

function writeConfig(array $extra = []): void {
  global $tmp, $tport, $adminPass, $apiKey, $secret;
  $cfg = $extra + ['admin_initial_password' => $adminPass, 'tcart_api_key' => $apiKey, 'tcart_callback_secret' => $secret,
    'tcart_sandbox' => false, 'tcart_base_url' => "http://127.0.0.1:$tport"];
  file_put_contents("$tmp/site/config.php", '<?php return ' . var_export($cfg, true) . ';');
}
writeConfig();

// The stand-in: invoices live in JSON files that the tests may edit.
file_put_contents($tmp . '/tcart/index.php', <<<'PHP'
<?php
header('Content-Type: application/json');
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$out = function (int $code, array $d) { http_response_code($code); echo json_encode($d); exit; };
if (($_SERVER['HTTP_X_API_KEY'] ?? '') !== trim(file_get_contents(__DIR__ . '/key.txt'))) $out(401, ['ok' => false, 'error' => 'bad key']);
if (is_file(__DIR__ . '/down')) $out(500, ['ok' => false, 'error' => 'down']);
if (!preg_match('#^/api/(sandbox/)?v1/invoices(?:/(\d+))?$#', $path, $m)) $out(404, ['ok' => false, 'error' => 'no route']);
if (!empty($m[2])) {
  $f = __DIR__ . "/{$m[2]}.json";
  is_file($f) ? $out(200, json_decode(file_get_contents($f), true)) : $out(404, ['ok' => false, 'error' => 'not found']);
}
$in = json_decode(file_get_contents('php://input'), true);
$id = 100 + count(glob(__DIR__ . '/*.json'));
$inv = ['ok' => true, 'invoice_id' => $id, 'tracking_code' => "TCO-$id", 'payment_url' => "http://{$_SERVER['HTTP_HOST']}/order/$id?t=x",
  'status' => 'pending', 'base_price_toman' => $in['amount_toman'], 'platform_fee_toman' => 350,
  'unique_amount_toman' => $in['amount_toman'] + 457, 'external_order_id' => $in['external_order_id'], 'request' => $in];
if (!empty($m[1])) $inv['sandbox'] = true;
file_put_contents(__DIR__ . "/$id.json", json_encode($inv));
$out(201, $inv);
PHP);
file_put_contents($tmp . '/tcart/key.txt', $apiKey);

$quiet = [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']];
$procs = [
  proc_open(['php', '-S', "127.0.0.1:$port", '-t', "$tmp/site"], $quiet, $p1),
  proc_open(['php', '-S', "127.0.0.1:$tport", "$tmp/tcart/index.php"], $quiet, $p2),
];
register_shutdown_function(function () use ($procs, $tmp) {
  foreach ($procs as $p) proc_terminate($p);
  exec('rm -rf ' . escapeshellarg($tmp));
});
foreach ([$port, $tport] as $p) for ($i = 0; $i < 50; $i++) { if (@fsockopen('127.0.0.1', $p)) break; usleep(100000); }

function http(string $file, $body, string $jar, array $headers = []): array {
  global $port, $tmp;
  $ch = curl_init("http://127.0.0.1:$port/$file");
  curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $headers,
    CURLOPT_COOKIEJAR => "$tmp/$jar", CURLOPT_COOKIEFILE => "$tmp/$jar"]);
  $res = (string) curl_exec($ch);
  $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
  curl_close($ch);
  return [$code, json_decode($res, true) ?? []];
}
function donate(string $action, array $post = [], string $jar = 'guest'): array { return http('donate.php', http_build_query(['action' => $action] + $post), $jar); }
function api(string $action, array $post = [], string $jar = 'guest'): array { return http('api.php', http_build_query(['action' => $action] + $post), $jar); }

/** Signs like the documented Python sample: sorted keys, compact, unescaped UTF-8. */
function callback(array $event, ?string $sig = null): array {
  global $secret;
  $sorted = $event; ksort($sorted);
  $sig ??= 'sha256=' . hash_hmac('sha256', json_encode($sorted, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), $secret);
  return http('donate.php?action=callback', json_encode($event), 'none', ['Content-Type: application/json', "X-Resid-Signature: $sig"]);
}
function setInvoice(int $id, array $changes): void {
  global $tmp;
  $f = "$tmp/tcart/$id.json";
  file_put_contents($f, json_encode($changes + json_decode(file_get_contents($f), true)));
}
function invoiceOf(string $token): array {
  global $pdo;
  $id = (int) $pdo->query("SELECT gateway_invoice_id FROM donation_payments WHERE token = " . $pdo->quote($token))->fetchColumn();
  global $tmp;
  return json_decode(file_get_contents("$tmp/tcart/$id.json"), true);
}
function eventFor(array $inv): array {
  return ['event' => 'payment.confirmed', 'invoice_id' => $inv['invoice_id'], 'tracking_code' => $inv['tracking_code'],
    'external_order_id' => $inv['external_order_id'], 'title' => 'کمک / بیماران', 'amount_toman' => $inv['unique_amount_toman'],
    'platform_fee_toman' => 350, 'status' => 'paid', 'vendor_id' => null];
}
/** Lets the next status call ask the gateway again without waiting for the poll gap. */
function forgetPoll(): void { global $pdo; $pdo->exec('UPDATE donation_payments SET last_checked_at = 0'); }
function countOf(string $sql): int { global $pdo; return (int) $pdo->query($sql)->fetchColumn(); }

$fails = 0;
function check(string $name, bool $cond): void {
  global $fails;
  echo ($cond ? 'PASS ' : 'FAIL ') . $name . "\n";
  if (!$cond) $fails++;
}

api('bootstrap'); // creates the database
$pdo = new PDO("sqlite:$tmp/site/data/app.sqlite");
$pdo->exec('PRAGMA busy_timeout = 5000');
$income = "SELECT COUNT(*) FROM accounting_transactions WHERE type = 'income'";

// --- the canonical JSON must equal Python's json.dumps(sort_keys=True, ensure_ascii=False, separators=(',', ':')) ---
define('DONATE_LIB', true);
require $root . '/donate.php';
check('canonical JSON matches the documented Python form',
  canonicalJson('{"b": {"z": null, "a": [1, 2.0, {"y":1,"x":"a/b"}]}, "a": "سلام\\n", "e": {}}') === '{"a":"سلام\\n","b":{"a":[1,2.0,{"x":"a/b","y":1}],"z":null},"e":{}}');

// --- validation ---
[, $r] = donate('init');
$csrf = $r['csrf'] ?? '';
check('init reports the gateway as ready and never leaks the key', ($r['ready'] ?? false) && !str_contains(json_encode($r), $apiKey));
[$c] = donate('start', ['amount' => 50000]);
check('start without CSRF is refused', $c === 403);
foreach (['9999', '500000001', 'abc', '-50000', '1e6', ''] as $bad) {
  [$c] = donate('start', ['csrf' => $csrf, 'amount' => $bad]);
  check("amount '$bad' is rejected", $c === 400);
}
foreach (['12345', '9120000001', '0912abc0001'] as $bad) {
  [$c] = donate('start', ['csrf' => $csrf, 'amount' => 50000, 'phone' => $bad]);
  check("phone '$bad' is rejected", $c === 400);
}
check('rejected requests leave no record', countOf('SELECT COUNT(*) FROM donation_payments') === 0);

// --- start ---
[$c, $r] = donate('start', ['csrf' => $csrf, 'amount' => '۵۰۰۰۰', 'name' => 'خیر نمونه', 'phone' => '۰۹۱۲۰۰۰۰۰۰۳']);
$token = $r['token'] ?? '';
$inv = invoiceOf($token);
check('start returns the gateway payment address (Persian digits accepted)', $c === 200 && $r['paymentUrl'] === $inv['payment_url']);
check('the gateway gets our order id, return and callback addresses', $inv['request']['external_order_id'] === $token
  && str_ends_with($inv['request']['return_url'], "/donate.html?r=$token") && str_ends_with($inv['request']['callback_url'], '/donate.php?action=callback'));
check('the donor phone is not sent to the gateway', !str_contains(json_encode($inv['request']), '09120000003'));
[, $r] = donate('status', ['token' => $token]);
check('a new donation is pending and shows the exact payable amount', $r['donation']['status'] === 'pending' && $r['donation']['payable'] === 50457);
check('the public receipt hides the phone', !str_contains(json_encode($r), '09120000003'));
[$c] = donate('status', ['token' => str_repeat('0', 32)]);
check('an unknown receipt is 404', $c === 404);

// --- callbacks that must not confirm anything ---
[$c] = callback(eventFor($inv), 'sha256=' . str_repeat('0', 64));
check('a forged signature is refused', $c === 401);
[$c] = callback(eventFor($inv));
check('a signed callback is not enough while the gateway still says pending', $c === 503 && countOf($income) === 0);
[$c] = callback(['amount_toman' => 50000] + eventFor($inv));
check('a callback with a different amount is refused', $c === 422);

// --- a paid invoice that does not match ours ---
setInvoice($inv['invoice_id'], ['status' => 'paid', 'unique_amount_toman' => 1000]);
forgetPoll();
[, $r] = donate('status', ['token' => $token]);
check('a paid invoice with another amount is not booked', $r['donation']['status'] === 'pending' && countOf($income) === 0);
setInvoice($inv['invoice_id'], ['unique_amount_toman' => 50457, 'external_order_id' => 'someone-else']);
forgetPoll(); donate('status', ['token' => $token]);
check('a paid invoice with another order id is not booked', countOf($income) === 0);

// --- the real thing ---
setInvoice($inv['invoice_id'], ['external_order_id' => $token]);
[$c] = callback(eventFor($inv));
check('a signed callback for a paid invoice is accepted', $c === 200);
[$c] = callback(eventFor($inv));
check('a repeated callback also gets 200', $c === 200);
forgetPoll();
[, $r] = donate('status', ['token' => $token]);
$year = jalaliYear(new DateTimeImmutable('now', new DateTimeZone('Asia/Tehran')));
check('the receipt is paid and numbered', $r['donation']['status'] === 'paid' && $r['donation']['invoiceNo'] === "MJ-$year-00001");
$tx = $pdo->query("SELECT * FROM accounting_transactions")->fetchAll(PDO::FETCH_ASSOC);
check('income is booked exactly once, without the gateway fee', count($tx) === 1 && (int) $tx[0]['amount'] === 50107 && $tx[0]['payment_method'] === 'online');
check('income goes to the donations category and the fund account', $tx[0]['category_id'] !== null && $tx[0]['bank_account_id'] !== null);
check('the donor was created with the phone', $pdo->query("SELECT phone FROM donors WHERE id = " . (int) $tx[0]['donor_id'])->fetchColumn() === '09120000003');

// --- found by polling alone, same donor again, then an anonymous one ---
[, $r] = donate('start', ['csrf' => $csrf, 'amount' => 70000, 'phone' => '09120000003']);
$t2 = $r['token'];
setInvoice(invoiceOf($t2)['invoice_id'], ['status' => 'paid']);
[, $r] = donate('status', ['token' => $t2]);
check('a payment is confirmed without any callback', $r['donation']['status'] === 'paid' && $r['donation']['invoiceNo'] === "MJ-$year-00002");
check('the same phone does not create a second donor', countOf('SELECT COUNT(*) FROM donors') === 1);

[, $r] = donate('start', ['csrf' => $csrf, 'amount' => 20000]);
$t3 = $r['token'];
setInvoice(invoiceOf($t3)['invoice_id'], ['status' => 'expired']);
[, $r] = donate('status', ['token' => $t3]);
check('an expired invoice is shown as expired', $r['donation']['status'] === 'expired');

// --- gateway trouble ---
touch("$tmp/tcart/down");
[$c, $r] = donate('start', ['csrf' => $csrf, 'amount' => 30000]);
check('a gateway failure gives a clear error', $c === 502 && !str_contains(json_encode($r), $apiKey));
check('the failed attempt is kept as an error', countOf("SELECT COUNT(*) FROM donation_payments WHERE status = 'error'") === 1);
unlink("$tmp/tcart/down");

// --- admin ---
[$c] = donate('admin_report');
check('the report needs an admin session', $c === 401);
[, $r] = api('bootstrap', [], 'admin');
api('admin_login', ['csrf' => $r['csrf'], 'username' => 'admin', 'password' => $adminPass], 'admin');
[$c, $r] = donate('admin_report', ['days' => 30], 'admin');
check('the report totals are right', $c === 200 && $r['summary'] === ['count' => 2, 'paid' => 120914, 'fee' => 700, 'net' => 120214]);
check('the report lists every attempt with the phone', count($r['items']) === 4 && $r['items'][3]['phone'] === '09120000003');
$late = array_values(array_filter($r['items'], fn($i) => $i['token'] === $t3))[0];
setInvoice(invoiceOf($t3)['invoice_id'], ['status' => 'paid']);
[$c] = donate('admin_recheck', ['id' => $late['id']], 'admin');
check('recheck without CSRF is refused', $c === 403);
[, $s] = donate('init', [], 'admin');
[$c, $r] = donate('admin_recheck', ['id' => $late['id'], 'csrf' => $s['csrf']], 'admin');
check('an admin recheck books a late payment', $c === 200 && $r['donation']['status'] === 'paid' && countOf($income) === 3);
check('an anonymous donor gets the shared record', countOf("SELECT COUNT(*) FROM donors WHERE name LIKE 'خیر ناشناس%'") === 1);

// --- sandbox payments never touch the books ---
writeConfig(['tcart_sandbox' => true]);
if (function_exists('opcache_reset')) opcache_reset();
sleep(3); // let the web server notice the new config.php
[, $r] = donate('start', ['csrf' => $csrf, 'amount' => 40000]);
$t4 = $r['token'];
setInvoice(invoiceOf($t4)['invoice_id'], ['status' => 'paid']);
[, $r] = donate('status', ['token' => $t4]);
check('a sandbox payment is paid but marked as a test, without an invoice number', $r['donation']['status'] === 'paid' && $r['donation']['test'] && $r['donation']['invoiceNo'] === null);
check('a sandbox payment is not booked', countOf($income) === 3);
writeConfig(['tcart_api_key' => '']);
sleep(3);
[$c] = donate('start', ['csrf' => $csrf, 'amount' => 40000]);
check('without a key online payment is switched off', $c === 503);

echo $fails === 0 ? "\nAll donation tests passed.\n" : "\n$fails test(s) FAILED.\n";
exit($fails === 0 ? 0 : 1);
