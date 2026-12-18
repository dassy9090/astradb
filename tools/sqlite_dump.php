<?php
// Decrypt the site's SQLCipher files into plain SQLite copies and print their layout.
// ASTRA_SRC_KEY=... php sqlite_dump.php <codec dir> <out dir> <file.db>...
declare(strict_types=1);

[$_, $codec, $out] = $argv;
$files = array_slice($argv, 3);
$password = (string)getenv('ASTRA_SRC_KEY');
if ($password === '') {
    fwrite(STDERR, "set ASTRA_SRC_KEY\n");
    exit(2);
}
require $codec . '/db_codec.php';

foreach ($files as $path) {
    $name = basename($path);
    $db = panel_db_open($path, ['password' => $password, 'backend' => 'shim', 'create' => false]);
    $plain = $out . '/' . $name;
    @unlink($plain);
    $db->exec("VACUUM INTO " . $db->quote($plain));
    $db = null;

    $p = new PDO('sqlite:' . $plain);
    $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    echo "==== $name\n";
    foreach ($p->query("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type DESC, name") as $r) {
        $rows = $r['type'] === 'table' ? ' -- ' . $p->query('SELECT count(*) FROM "' . str_replace('"', '""', $r['name']) . '"')->fetchColumn() . ' rows' : '';
        echo preg_replace('/\s+/', ' ', (string)$r['sql']), ";$rows\n";
    }
}
