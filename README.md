# AstraDB

c/c++ 언어로 직접 개발한 데이터베이스예요, 엔진은 C++17, PHP 확장은 C로 코딩했습니다.
파일 하나에 여러 테이블을 저장하고, 모든 페이지를 AES256 GCM 모드로 암호화합니다.

# 사용법

- **파일 모드**: php가 이 db 파일을 직접 엽니다, 보통 서버 1대, 소규모 사이트 전용
- **서버 모드**: `astrad` 데몬이 파일을 열고 php는 소켓으로 붙어요. 쓰기를 모아서 한 번에 커밋하고, 다른 서버로 복제와 장애 전환이 돼요. 사이트가 커지면 이쪽이에요.

## 구조

```
include/astradb.h   c api (php 확장이 이걸 씀)
src/format.h        디스크 형식 상수, 경계 검사하는 Reader/Writer
src/crypto.*        AES 256 GCM 모드, 난수
src/file.*          파일 입출력, fsync, 쓰기/잠금
src/readers.*       읽기 스냅숏 표 (어떤 커밋을 누가 아직 보고 있는지)
src/node.*          페이지 인코딩과 검증
src/db.*            B+트리, 트랜잭션, 빈 페이지 관리, 검사, 백업
src/store.h         데이터 베이스 파일 (db) 과 서버 접속(Remote)의 공통 인터페이스
src/proto.h         서버 통신 형식
src/net.*           소켓, TLS, HMAC
src/session.h       토큰 인증 (양쪽이 서로 확인)
src/remote.*        서버 모드 클라이언트
src/log.*           복제 로그 (암호화, 추가만 함)
src/server.*        astrad 본체: 연결, 읽기, 그룹 커밋
src/repl.cpp        복제, 전체 복사, 장애 전환
src/api.cpp         c 래퍼 (c++ 예외가 밖으로 새지 않음)
php/                php 확장 (astradb.so)
tools/astra.cpp     명령줄 도구
tools/astrad.cpp    서버 데몬
deploy/             테스트 하다 남은 찌꺼기,예시, systemd 유닛
tests/              엔진 테스트, 서버 테스트, PHP 테스트
```

## 엔진 동작

- 페이지는 4096바이트. 12바이트 nonce와 16바이트 태그를 빼고 나머지가 암호문이에요.
- 페이지마다 파일 ID와 페이지 번호를 AAD로 묶어서, 페이지를 다른 위치나 다른 파일로 옮기면 바로 걸려요.
- 노드 안에는 그 페이지를 쓴 트랜잭션 번호가 있고, 부모가 가리키는 번호와 같아야 읽어요.
- 쓰기는 copy on write라서 마지막 커밋이 보는 페이지는 덮어쓰지 않아요.
  새 페이지 기록 → fsync → meta 기록 → fsync 순서라 어느 순간 꺼져도 직전 커밋으로 돌아가요.
- **읽기는 잠금을 안 잡아요.** 읽기는 시작할 때의 커밋을 스냅숏으로 보고, 그 번호를 `<db>-readers` 파일에 적어 둬요.
  쓰기는 누가 아직 보고 있는 옛 페이지를 재사용하지 않아요. 그래서 읽기와 쓰기가 서로 안 기다려요. 쓰기끼리만 하나씩이에요.
- 1024바이트 넘는 값은 따로 페이지 체인에 저장해요.

## 서버 모드 동작

- **그룹 커밋**: 여러 PHP 요청의 쓰기를 큐에 모아서 트랜잭션 하나로 묶어 커밋해요. fsync 한 번에 수백 건이 들어가요.
- **쓰기 트랜잭션**: PHP 쪽에서 `begin()` 하면 변경은 클라이언트에 모아 두고, 읽은 것들(값, 개수, scan 결과, 테이블 목록)은 해시로 기억해요.
  `commit()` 때 한꺼번에 보내면 서버가 그 사이 읽은 게 바뀌었는지 확인하고, 바뀌었으면 거절해요 (`-9`).
  `transaction()` 은 이 경우 콜백을 다시 돌려요 (최대 5번). 그러니 콜백 안에서는 DB 말고 다른 부작용(메일 발송 등)을 하지 마세요.
- **로그 먼저**: 커밋은 암호화된 로그에 먼저 쓰고 DB에 반영해요. 중간에 꺼지면 재시작할 때 로그에서 이어서 반영해요.
- **복제**: replica는 primary의 로그를 받아서 그대로 반영해요. 처음 붙거나 너무 뒤처지면 전체 복사부터 해요.
  `sync_replicas = 1` 이면 replica 하나가 받았다고 할 때까지 응답을 미뤄요 (시간 초과면 경고 남기고 진행).
- **장애 전환**: `astra promote` 로 replica를 primary로 올려요. 에포크(epoch)가 하나 올라가고,
  옛 primary는 살아 돌아오면 더 높은 에포크를 보고 스스로 replica로 내려가요.
  같은 에포크의 primary가 둘 보이면 둘 다 쓰기를 멈추고 관리자가 하나를 올릴 때까지 기다려요.
- PHP는 서버 목록을 받아서 그중 primary를 찾아 붙어요.

## 제한

| 항목 | 한도 |
| --- | --- |
| 테이블 이름 | 1~64자, 영문 숫자 `_ - .`, `_astra` 로 시작하면 안 됨 (서버용) |
| 키 | 1~512바이트, 아무 바이트나 |
| 값 | 0~16MB |
| 트랜잭션 하나 (파일 모드) | 페이지 16384개 (대략 64MB 변경) |
| 트랜잭션 하나 (서버 모드) | 쓰기 10000건, 79MB |
| scan 한 번 | 100000개, 64MB |
| 읽기 스냅숏 | 동시에 1024개 (파일당) |

## 빌드 (리눅스 서버)

```sh
sudo apt install build-essential pkg-config libssl-dev php8.3-dev
make                      # build/astra, build/astrad, 테스트
make test                 # 엔진 + 서버 테스트
make asan                 # 메모리 오류 검사
make tsan                 # 스레드 경합 검사 (서버)
make php                  # build/php/modules/astradb.so
sudo make -C build/php install
echo "extension=astradb" | sudo tee /etc/php/8.3/mods-available/astradb.ini
sudo phpenmod astradb && sudo systemctl reload php8.3-fpm
php -d extension=build/php/modules/astradb.so tests/php_smoke.php
```

## 서버 설치 (한 대)

```sh
sudo useradd --system --home /var/lib/astradb --shell /usr/sbin/nologin astrad
sudo install -d -o astrad -g astrad -m 0700 /var/lib/astradb
sudo install -d -o root -g astrad -m 0750 /etc/astradb
sudo install -m 0755 build/astrad build/astra /usr/local/bin/

# 키와 토큰 (전부 astrad 소유, 0400)
for f in db.key user.token admin.token; do
  build/astra keygen | sudo install -o astrad -g astrad -m 0400 /dev/stdin /etc/astradb/$f
done

sudo install -o root -g astrad -m 0640 deploy/astrad.conf.example /etc/astradb/astrad.conf
sudo install -m 0644 deploy/astrad.service /etc/systemd/system/
sudo systemctl enable --now astrad

# php-fpm이 소켓에 붙을 수 있게
sudo usermod -aG astrad www-data && sudo systemctl restart php8.3-fpm
```

PHP에는 **user 토큰만** 줘요. DB 키와 admin 토큰은 PHP가 몰라도 돼요.
user 토큰은 php-fpm만 읽는 파일에 두세요 (예: `/etc/myapp/astra.token`, www-data 0400).

기존 파일 모드 DB를 그대로 `db =` 에 지정하면 서버가 이어서 써요.
서버가 도는 동안에는 그 파일을 PHP나 `astra put` 으로 직접 쓰지 마세요. 로그에 안 남아서 복제가 어긋나요.

## 복제 (두 대 이상)

각 서버 설정에 다른 서버들을 `peers` 로 적고, `replica_token_file` 은 모든 서버에 같은 내용으로 둬요.
DB 키(`db.key`)도 모든 서버가 같아야 해요. 서버끼리는 TCP+TLS로 붙어요.

```
# A (처음 primary)               # B
role = primary                   role = replica
listen = tcp:10.0.0.5:7420       listen = tcp:10.0.0.6:7420
peers = tcp:10.0.0.6:7420        peers = tcp:10.0.0.5:7420
```

B를 켜면 A에서 전체를 복사한 뒤 따라가요. 상태는 이렇게 봐요.

```sh
astra status tcp:10.0.0.5:7420 --token-file /etc/astradb/admin.token --tls-ca /etc/astradb/tls/ca.crt
```

A가 죽었을 때:

```sh
astra promote tcp:10.0.0.6:7420 --token-file /etc/astradb/admin.token --tls-ca /etc/astradb/tls/ca.crt
```

PHP가 서버 목록을 둘 다 갖고 있으면 알아서 B로 붙어요. A가 돌아오면 B를 따라가요.
`sync_replicas` 가 0이면 A가 죽기 직전 몇 건은 B에 못 갔을 수 있어요. 그 몇 건은 A가 돌아올 때 버려져요.
잃으면 안 되는 데이터면 `sync_replicas = 1` 로 두세요.

## PHP

```php
// 서버 모드
$db = AstraDB::connect('unix:/run/astrad/astrad.sock', trim(file_get_contents('/etc/myapp/astra.token')));
$db = AstraDB::connect('tcp:10.0.0.5:7420,tcp:10.0.0.6:7420', $token, [
    'tls_ca'     => '/etc/myapp/ca.crt',
    'timeout'    => 5000,
    'replica_ok' => false,   // true면 replica에 붙어 읽기만 해도 됨
]);

// 파일 모드
$db = new AstraDB('/var/lib/myapp/site.adb', $key, [
    'create'   => true,
    'readonly' => false,
    'timeout'  => 5000,    // 쓰기 잠금 대기 ms
    'sync'     => true,    // false: 프로세스가 죽어도 안전, 정전에는 마지막 몇 커밋 잃을 수 있음
]);

$db->put('members', '1042', json_encode($member));
$json = $db->get('members', '1042');          // 없으면 null
$db->has('members', '1042');
$db->delete('members', '1042');               // 지웠으면 true
$db->count('members');

$db->scan('members', ['prefix' => 'u:', 'limit' => 50]);      // [[키, 값], ...]
$db->scan('members', ['start' => 'a', 'end' => 'm', 'reverse' => true]);
$db->scan('members', ['keys_only' => true]);                  // [키, ...]
$db->tables();
$db->createTable('logs');
$db->drop('logs');

// 콜백이 끝나면 커밋, 예외가 나면 롤백. 서버 모드에서 충돌하면 다시 실행
$db->transaction(function (AstraDB $db) {
    $n = (int) $db->get('wallet', '1042');
    $db->put('wallet', '1042', (string) ($n - 500));
    $db->put('orders', 'o:91', '...');
});

$db->begin();            // begin(false) 이면 읽기 트랜잭션 (일관된 스냅숏)
$db->commit();
$db->rollback();

$db->check();            // ['ok' => true, 'problems' => [], ...]  서버 모드는 admin 토큰 필요
$db->backup('/backup/site-2026-12-18.adb', $newKey);   // 서버 모드는 서버 쪽 경로, admin 토큰 필요
$db->close();
```

에러는 전부 `AstraDBException` (RuntimeException 상속)이고, 잘못된 인자는 `ValueError`예요.
에러 코드: -1 입출력, -2 파일 손상, -3 키나 토큰 틀림, -4 바쁨 (잠금 대기 초과, primary 아님), -5 인자, -6 상태, -7 메모리, -8 용량, -9 충돌 (다시 실행).

키는 32바이트 원본이나 64자리 hex로 넘겨요. `astra keygen` 으로 만들어요. 토큰도 같은 걸로 만들면 돼요.

## 보안

- 파일 모드: 키는 웹 루트 밖에 두고 php-fpm 사용자만 읽게 하세요. DB 파일은 0600, 심볼릭 링크는 안 열어요. `open_basedir` 를 지켜요.
- 서버 모드: 토큰은 네트워크로 안 보내요. 양쪽이 무작위 값에 HMAC을 서로 만들어 보여 주는 식이라, 가짜 서버도 걸러져요.
- 토큰은 세 가지예요. user (데이터 읽기 쓰기), admin (검사, 백업, 상태, promote), replica (서버끼리). 셋 다 달라야 해요.
- 루프백이 아닌 TCP는 TLS 없이 열지 않아요 (서버, 클라이언트 둘 다). TLS 1.2 이상, 인증서와 호스트 이름을 확인해요.
- astrad는 키와 토큰 파일이 자기 소유에 0600/0400이 아니면 시작을 거부해요. 설정 파일도 남이 못 쓰게 돼 있어야 해요.
- 큰 요청은 서버 전체 메모리 예산(`request_mem_mb`) 안에서만 받아요. 연결 수, 대기 시간, 스냅숏 유지 시간에도 상한이 있어요.
- PHP 쪽 키와 토큰 인자는 `SensitiveParameter` 라 스택 트레이스에 안 찍혀요. 객체는 clone, serialize가 막혀 있어요.
- 키를 잃어버리면 데이터는 복구할 수 없어요. 키도 따로 백업하세요.

## 알아둘 점

- 아직 실제 서버에서 돌려 본 적이 없어요. 처음엔 `make test`, `make asan`, `make tsan` 이 다 통과하는지 보고,
  스테이징에서 부하를 걸어 본 다음 옮기세요.
- 장애 전환은 자동이 아니에요. primary가 죽으면 사람이 `astra promote` 를 해야 해요.
  자동으로 하려면 합의 알고리즘(Raft 같은)이 필요한데 아직 없어요.
- 데이터는 서버 한 대 디스크에 다 들어가야 해요 (나눠 담기 없음). 쓰기는 primary 하나가 다 받아요.
- SQL은 없어요. 키 순서 조회(scan)와 개수만 돼요. 검색용 보조 인덱스는 직접 테이블을 하나 더 만들어 관리하세요.
- 서버 모드의 쓰기 트랜잭션은 충돌하면 다시 돌아요. 같은 키를 엄청 자주 고치면 (조회수 카운터 같은) 재시도가 늘어요.
  그런 값은 키를 나눠서 (`views:42:0` ~ `views:42:15`) 쓰고 합쳐서 읽으세요.
- 빈 페이지는 다시 쓰지만 파일 크기는 줄지 않아요. 줄이려면 `backup()` 으로 사본을 만들어 바꾸세요.
- 같은 키로 아주 오래 쓰면 (페이지 쓰기 수십억 번) 암호 nonce가 겹칠 확률이 조금씩 생겨요. 몇 년에 한 번 `backup` 으로 키를 바꾸세요.
- 정수 키를 순서대로 쓰려면 `sprintf('%010d', $id)` 처럼 자릿수를 맞추세요.

## 명령줄 도구

```sh
export ASTRADB_KEY=$(cat /etc/astradb/db.key)
astra check site.adb
astra tables site.adb
astra get site.adb members 1042
astra scan site.adb members u:
astra backup site.adb copy.adb --new-key-file new.key
astra status unix:/run/astrad/astrad.sock --token-file /etc/astradb/admin.token
astra promote tcp:10.0.0.6:7420 --token-file admin.token --tls-ca ca.crt
```

키는 명령줄 인자로 받지 않아요 (프로세스 목록에 보이니까요)