# needs pkg = build-essential pkg-config libssl-dev php8.3-dev
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/build/php"

rm -rf "$out"
mkdir -p "$out/src" "$out/include"
cp "$root"/php/config.m4 "$root"/php/astradb.c "$root"/php/php_astradb.h "$out/"
cp "$root"/src/*.cpp "$root"/src/*.h "$out/src/"
cp "$root"/include/astradb.h "$out/include/"

cd "$out"
"${PHPIZE:-phpize}"
if [ -n "${PHP_CONFIG:-}" ]; then
    ./configure --enable-astradb --with-php-config="$PHP_CONFIG"
else
    ./configure --enable-astradb
fi
make -j"$(nproc 2>/dev/null || echo 2)"

echo
echo "built $out/modules/astradb.so"
echo "install: sudo make -C $out install, then add extension=astradb to php.ini"
echo