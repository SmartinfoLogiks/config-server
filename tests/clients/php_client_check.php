<?php
declare(strict_types=1);

require __DIR__ . '/../../clients/php/ConfigClient.php';
error_reporting(E_ALL);
set_error_handler(function (int $no, string $message): bool {
    throw new ErrorException($message, 0, $no);
});

function ensure(bool $condition, string $what): void
{
    if (!$condition) {
        throw new RuntimeException("failed: $what");
    }
}

function fails(int $status, callable $fn): void
{
    try {
        $fn();
    } catch (ConfigException $e) {
        ensure($e->status === $status, "expected $status got {$e->status} {$e->getMessage()}");
        return;
    }
    throw new RuntimeException("expected failure $status");
}

$url = getenv('CONFIG_URL');
$token = getenv('CONFIG_TOKEN');
$ca = getenv('CONFIG_CA');
$apcu = function_exists('apcu_enabled') && apcu_enabled();

foreach ($apcu ? [false, true] : [false] as $shared) {
    $options = ['ca_file' => $ca, 'cache_ttl' => 0, 'apcu' => $shared];
    $client = new ConfigClient($url, $token, $options);
    $value = ['nested' => [1, 2.5, 3.0, true, null, 'ü']];

    $client->set('billing', 'php.value', $value, true, 0);
    fails(409, fn () => $client->set('billing', 'php.value', 1, null, 0));
    $got = $client->get('billing', 'php.value');
    // JSON does not distinguish 3.0 from 3 on the server side.
    ensure($got == $value, 'round trip');
    ensure($client->getModule('billing')['php.value'] == $value, 'revalidated');
    ensure($client->getAll()['billing']['php.value'] == $value, 'all');
    ensure($client->get('billing', 'absent', null) === null, 'null default');
    ensure($client->get('nomodule', 'x', 7) === 7, 'module default');
    fails(404, fn () => $client->get('billing', 'absent'));
    fails(403, fn () => (new ConfigClient($url, getenv('CONFIG_READ_TOKEN'), $options))->set('billing', 'x', 1));

    // Certificate verification: without the private CA the call fails.
    fails(0, fn () => (new ConfigClient($url, $token, ['apcu' => false]))->getAll());

    $stale = 0;
    $flaky = new ConfigClient($url, $token, $options + ['on_stale' => function () use (&$stale) { $stale++; }]);
    $flaky->getModule('billing');
    $base = new ReflectionProperty(ConfigClient::class, 'base');
    $base->setAccessible(true);
    $base->setValue($flaky, 'https://localhost:1/api/v1');
    ensure($flaky->getModule('billing')['php.value'] == $value, 'stale value');
    ensure($stale === 1, 'stale callback');

    ensure(!str_contains(print_r($client, true), $token), 'token hidden');
    $client->delete('billing', 'php.value');
    fails(401, fn () => (new ConfigClient($url, substr($token, 0, -2) . 'xx', $options))->getAll());
    echo 'checked ' . ($shared ? 'APCu' : 'memory') . " cache\n";
}

try {
    new ConfigClient('http://localhost', $token);
    throw new RuntimeException('http accepted');
} catch (InvalidArgumentException) {
}
// Encrypted responses over plain HTTP.
$httpUrl = getenv('CONFIG_HTTP_URL');
$sealed = getenv('CONFIG_SEALED_TOKEN');
$options = ['allow_http' => true, 'cache_ttl' => 0];
$opened = new ConfigClient($httpUrl, $sealed, $options + ['response_key' => getenv('CONFIG_RESPONSE_KEY')]);
ensure($opened->get('billing', 'sealed.value') === ['ü', 1], 'decrypted');
ensure($opened->get('billing', 'sealed.value') === ['ü', 1], 'revalidated');
fails(422, fn () => (new ConfigClient($httpUrl, $sealed, $options + ['response_key' => 'cfgk_' . str_repeat('A', 43)]))->getAll());
fails(422, fn () => (new ConfigClient($httpUrl, $sealed, $options))->getAll());
fails(403, fn () => (new ConfigClient($httpUrl, $token, $options))->getAll()); // HTTPS-only app
echo "checked encrypted responses\n";
echo "ALL OK\n";
