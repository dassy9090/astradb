<?php
// php -d extension=build/php/modules/astradb.so tests/php_remote.php unix:/path/astrad.sock <token>
declare(strict_types=1);

$fails = 0;
function ok(bool $cond, string $what): void {
    global $fails;
    if (!$cond) { $fails++; echo "FAIL $what\n"; }
}

[$_, $addr, $token] = $argv;
$db = AstraDB::connect($addr, $token);

$db->put('members', '1', json_encode(['name' => 'kyo']));
ok(json_decode($db->get('members', '1'), true)['name'] === 'kyo', 'get');
ok($db->has('members', '1') && $db->count('members') === 1, 'has and count');

foreach (['a1', 'a2', 'b1'] as $k) $db->put('t', $k, "v$k");
ok($db->scan('t', ['prefix' => 'a']) === [['a1', 'va1'], ['a2', 'va2']], 'prefix scan');

$r = $db->transaction(function (AstraDB $d) {
    $n = (int)($d->get('t', 'counter') ?? '0');
    $d->put('t', 'counter', (string)($n + 1));
    return $n + 1;
});
ok($r === 1 && $db->get('t', 'counter') === '1', 'transaction');

// 2 clients racing on one counter: retries must keep every increment
$other = AstraDB::connect($addr, $token);
for ($i = 0; $i < 50; $i++) {
    $c = $i % 2 ? $db : $other;
    $c->transaction(function (AstraDB $d) {
        $d->put('t', 'counter', (string)((int)$d->get('t', 'counter') + 1));
    });
}
ok($db->get('t', 'counter') === '51', 'counter after 50 increments');

$db->begin();
$db->put('t', 'gone', 'x');
$db->rollback();
ok(!$db->has('t', 'gone'), 'rollback');

try {
    AstraDB::connect($addr, str_repeat('x', 40));
    ok(false, 'wrong token accepted');
} catch (AstraDBException $e) {
    ok(!str_contains($e->getTraceAsString(), 'xxxx'), 'token hidden in trace');
}

$db->drop('t');
$db->drop('members');
$db->close();
$other->close();
echo $fails ? "$fails failed\n" : "all ok\n";
exit($fails ? 1 : 0);