<?php
// php -d extension=build/php/modules/astradb.so tests/php_smoke.php
declare(strict_types=1);

$fails = 0;
function ok(bool $cond, string $what): void {
    global $fails;
    if (!$cond) { $fails++; echo "FAIL $what\n"; }
}
function throws(callable $fn, string $class, string $what): void {
    try { $fn(); ok(false, "$what (no exception)"); }
    catch (Throwable $e) { ok($e instanceof $class, "$what (" . get_class($e) . ': ' . $e->getMessage() . ')'); }
}

$dir = sys_get_temp_dir() . '/astra-smoke-' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
$file = "$dir/site.adb";
$key = random_bytes(32);

$db = new AstraDB($file, $key);
$db->put('members', '1042', json_encode(['name' => 'kyo']));
ok(json_decode($db->get('members', '1042'), true)['name'] === 'kyo', 'get');
ok($db->get('members', 'nope') === null, 'missing key is null');
ok($db->has('members', '1042'), 'has');
ok($db->count('members') === 1, 'count');

foreach (['a1', 'a2', 'b1'] as $k) $db->put('t', $k, "v$k");
$rows = $db->scan('t', ['prefix' => 'a']);
ok($rows === [['a1', 'va1'], ['a2', 'va2']], 'prefix scan');
ok($db->scan('t', ['reverse' => true, 'keys_only' => true]) === ['b1', 'a2', 'a1'], 'reverse keys');
ok($db->scan('t', ['start' => 'a2', 'limit' => 1]) === [['a2', 'va2']], 'start and limit');
ok($db->tables() === ['members', 't'], 'tables');

$r = $db->transaction(function (AstraDB $d) { $d->put('t', 'c1', 'x'); return 7; });
ok($r === 7 && $db->has('t', 'c1'), 'transaction commits');
throws(function () use ($db) {
    $db->transaction(function (AstraDB $d) { $d->put('t', 'c2', 'x'); throw new LogicException('stop'); });
}, LogicException::class, 'callback exception passes through');
ok(!$db->has('t', 'c2') && !$db->inTransaction(), 'transaction rolled back');

$db->begin();
$db->put('t', 'd1', 'x');
$db->rollback();
ok(!$db->has('t', 'd1'), 'manual rollback');

throws(fn() => $db->put('t', '', 'x'), AstraDBException::class, 'empty key');
throws(fn() => $db->put('bad table', 'k', 'x'), AstraDBException::class, 'bad table name');
throws(fn() => $db->scan('t', ['limit' => 0]), ValueError::class, 'bad limit');
throws(fn() => $db->scan('t', ['nope' => 1]), ValueError::class, 'unknown option');
throws(fn() => new AstraDB($file, 'short'), ValueError::class, 'short key');
throws(fn() => new AstraDB($file, random_bytes(32)), AstraDBException::class, 'wrong key');
throws(fn() => new AstraDB("$file\0x", $key), ValueError::class, 'nul in path');
throws(fn() => clone $db, Error::class, 'no clone');
throws(fn() => serialize($db), Exception::class, 'no serialize');

try { new AstraDB($file, str_repeat('Z', 32)); } catch (AstraDBException $e) {
    ok(!str_contains($e->getTraceAsString(), 'ZZZZ'), 'key hidden in trace');
}

$check = $db->check();
ok($check['ok'] && $check['leaked_pages'] === 0, 'check');

$copy = "$dir/copy.adb";
$key2 = bin2hex(random_bytes(32));
$db->backup($copy, $key2);
$db2 = new AstraDB($copy, $key2, ['readonly' => true]);
ok($db2->get('members', '1042') !== null, 'backup readable with new key');
throws(fn() => $db2->put('t', 'k', 'v'), AstraDBException::class, 'readonly');
$db2->close();
throws(fn() => $db2->get('t', 'k'), AstraDBException::class, 'closed');

$db->close();
@unlink($copy);
@unlink($file);
@rmdir($dir);

echo $fails ? "$fails failed\n" : "all ok\n";
exit($fails ? 1 : 0);