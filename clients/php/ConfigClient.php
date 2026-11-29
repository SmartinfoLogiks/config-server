<?php
/**
 * Config Server client. Single file, PHP 8.1+, needs ext-curl and ext-json.
 *
 *   require 'ConfigClient.php';
 *   $config = new ConfigClient('https://config.example.com', getenv('CONFIG_TOKEN'));
 *   $currency = $config->get('billing', 'currency', 'USD');
 *
 * Application settings on the server:
 *   Encrypt responses on: pass ['response_key' => getenv('CONFIG_RESPONSE_KEY')] (needs ext-openssl)
 *   Allow plain HTTP (test environments): an http:// URL also needs ['allow_http' => true]
 *
 * HTTPS certificates are always verified. Values are cached in memory only and
 * never written to disk. Under PHP-FPM, enable the 'apcu' option so the cache
 * is shared between requests; otherwise every request calls the server.
 */

declare(strict_types=1);

class ConfigException extends RuntimeException
{
    /** @param int $status HTTP status, or 0 if the server could not be reached */
    public function __construct(string $message, public readonly int $status = 0)
    {
        parent::__construct($message, $status);
    }
}

class ConfigClient
{
    private string $base;
    private float $timeout;
    private int $cacheTtl;
    private int $maxStale;
    private ?string $caFile;
    private bool $useApcu;
    private string $cachePrefix;
    private $onStale;
    private array $memory = [];
    private ?string $responseKey = null;

    /**
     * Options:
     *   ca_file    CA certificate to trust, for private or self-signed CAs
     *   timeout    seconds per request (default 5)
     *   cache_ttl  seconds a response is reused without asking the server (default 60)
     *   max_stale  seconds past cache_ttl cached data may be used while the server
     *              is unreachable (default 3600; 0 disables)
     *   on_stale   callable(ConfigException) called when stale data is served
     *   apcu       true to share the cache between requests through APCu
     *   allow_http true to permit an http:// URL (test environments only)
     *   response_key  cfgk_... key, for "encrypted response" applications
     */
    public function __construct(string $baseUrl, #[\SensitiveParameter] private string $token, array $options = [])
    {
        $http = ($options['allow_http'] ?? false) === true && stripos($baseUrl, 'http://') === 0;
        if (stripos($baseUrl, 'https://') !== 0 && !$http) {
            throw new InvalidArgumentException('Base URL must start with https:// (http:// needs allow_http)');
        }
        if (!empty($options['response_key'])) {
            if (!preg_match('/^cfgk_([A-Za-z0-9_-]{43})$/D', $options['response_key'], $match)) {
                throw new InvalidArgumentException('response_key must look like cfgk_...');
            }
            $this->responseKey = base64_decode(strtr($match[1], '-_', '+/') . '=', true);
        }
        if ($token === '') {
            throw new InvalidArgumentException('Token is required');
        }
        $this->base = rtrim($baseUrl, '/') . '/api/v1';
        $this->caFile = $options['ca_file'] ?? null;
        $this->timeout = (float) ($options['timeout'] ?? 5);
        $this->cacheTtl = (int) ($options['cache_ttl'] ?? 60);
        $this->maxStale = (int) ($options['max_stale'] ?? 3600);
        $this->onStale = $options['on_stale'] ?? null;
        $this->useApcu = !empty($options['apcu']) && function_exists('apcu_enabled') && apcu_enabled();
        $this->cachePrefix = 'cfgclient:' . hash('sha256', $this->base . '|' . $token) . ':';
    }

    public function __debugInfo(): array
    {
        return ['base' => $this->base]; // keep the token and key out of var_dump output
    }

    /** Decrypts a response, or fails if it is altered, readable or for another request. */
    private function open(array $envelope, string $method, string $path, string $nonce): array
    {
        if ($this->responseKey === null) {
            if (($envelope['encrypted'] ?? null) === true) {
                throw new ConfigException('This application returns encrypted responses: set response_key', 422);
            }
            return $envelope;
        }
        $part = fn (string $name): string => is_string($envelope[$name] ?? null)
            ? (string) base64_decode($envelope[$name], true) : '';
        $iv = $part('iv');
        $tag = $part('tag');
        $plain = false;
        // The tag length is checked because openssl_decrypt accepts truncated tags.
        if (($envelope['alg'] ?? null) === 'A256GCM' && strlen($iv) === 12 && strlen($tag) === 16) {
            $plain = openssl_decrypt($part('data'), 'aes-256-gcm', $this->responseKey, OPENSSL_RAW_DATA,
                $iv, $tag, "config-response-v1\n$method\n$path\n$nonce");
        }
        $data = $plain === false ? null : json_decode($plain, true);
        if (!is_array($data)) {
            throw new ConfigException('Cannot decrypt the response: check response_key and the application settings', 422);
        }
        return $data;
    }

    /** [module => [key => value]] for every module the token may read. */
    public function getAll(): array
    {
        return $this->cached('/config')['modules'];
    }

    /** [key => value] for one module. */
    public function getModule(string $module): array
    {
        return $this->cached('/config/' . $this->segment($module))['values'];
    }

    /**
     * One value. Pass a third argument to get it back when the value does not
     * exist. JSON objects are returned as associative arrays.
     */
    public function get(string $module, string $key, mixed $default = null): mixed
    {
        $hasDefault = func_num_args() > 2;
        try {
            $values = $this->getModule($module);
        } catch (ConfigException $e) {
            if ($e->status === 404 && $hasDefault) {
                return $default;
            }
            throw $e;
        }
        if (array_key_exists($key, $values)) {
            return $values[$key];
        }
        if ($hasDefault) {
            return $default;
        }
        throw new ConfigException("Key '$key' not found in module '$module'", 404);
    }

    /**
     * Create or update a key (needs write permission). $expectedVersion
     * (0 = must not exist) makes the call fail with status 409 on a conflict.
     * Use new stdClass() to store an empty JSON object.
     */
    public function set(string $module, string $key, mixed $value, ?bool $secret = null, ?int $expectedVersion = null): array
    {
        $body = ['value' => $value];
        if ($secret !== null) {
            $body['secret'] = $secret;
        }
        if ($expectedVersion !== null) {
            $body['expectedVersion'] = $expectedVersion;
        }
        return $this->write('PUT', $module, $key, $body);
    }

    public function delete(string $module, string $key): array
    {
        return $this->write('DELETE', $module, $key, null);
    }

    public function clearCache(): void
    {
        $this->memory = [];
        if ($this->useApcu) {
            apcu_delete(new APCUIterator('/^' . preg_quote($this->cachePrefix, '/') . '/'));
        }
    }

    private function segment(string $name): string
    {
        if ($name === '' || $name === '.' || $name === '..') {
            throw new InvalidArgumentException('Invalid module or key name');
        }
        return rawurlencode($name);
    }

    private function write(string $method, string $module, string $key, ?array $body): array
    {
        $path = '/config/' . $this->segment($module) . '/' . $this->segment($key);
        try {
            return $this->send($method, $path, $body)['data'];
        } finally {
            $this->clearCache();
        }
    }

    private function load(string $path): ?array
    {
        if (!$this->useApcu) {
            return $this->memory[$path] ?? null;
        }
        $entry = apcu_fetch($this->cachePrefix . $path, $found);
        return $found ? $entry : null;
    }

    private function save(string $path, array $entry): void
    {
        if ($this->useApcu) {
            apcu_store($this->cachePrefix . $path, $entry, max(1, $this->cacheTtl + $this->maxStale));
        } else {
            $this->memory[$path] = $entry;
        }
    }

    private function forget(string $path): void
    {
        unset($this->memory[$path]);
        if ($this->useApcu) {
            apcu_delete($this->cachePrefix . $path);
        }
    }

    private function cached(string $path): array
    {
        $entry = $this->load($path);
        $age = $entry === null ? null : microtime(true) - $entry['at'];
        if ($entry !== null && $age < $this->cacheTtl) {
            return $entry['data'];
        }
        try {
            $res = $this->send('GET', $path, null, $entry['etag'] ?? null);
        } catch (ConfigException $e) {
            $temporary = $e->status === 0 || $e->status === 429 || $e->status >= 500;
            if ($temporary && $entry !== null && $age < $this->cacheTtl + $this->maxStale) {
                if ($this->onStale !== null) {
                    ($this->onStale)($e);
                }
                return $entry['data'];
            }
            if ($e->status === 401) {
                $this->clearCache(); // revoked or expired: forget everything
            } else {
                $this->forget($path);
            }
            throw $e;
        }
        if ($res['status'] !== 304) {
            $entry = ['etag' => $res['etag'], 'data' => $res['data']];
        }
        $entry['at'] = microtime(true);
        $this->save($path, $entry);
        return $entry['data'];
    }

    private function send(string $method, string $path, ?array $body = null, ?string $etag = null): array
    {
        $headers = ['Authorization: Bearer ' . $this->token, 'Accept: application/json'];
        $responseEtag = null;
        $nonce = '';
        if ($this->responseKey !== null) {
            $nonce = bin2hex(random_bytes(16));
            $headers[] = 'X-Config-Nonce: ' . $nonce;
        }
        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_FOLLOWLOCATION => false, // never send the token elsewhere
            CURLOPT_TIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_HEADERFUNCTION => function ($curl, string $line) use (&$responseEtag): int {
                if (stripos($line, 'etag:') === 0) {
                    $responseEtag = trim(substr($line, 5));
                }
                return strlen($line);
            },
        ];
        if ($this->caFile !== null) {
            $options[CURLOPT_CAINFO] = $this->caFile;
        }
        if ($body !== null) {
            $options[CURLOPT_POSTFIELDS] = json_encode($body, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
            $headers[] = 'Content-Type: application/json';
        }
        if ($etag !== null) {
            $headers[] = 'If-None-Match: ' . $etag;
        }
        $options[CURLOPT_HTTPHEADER] = $headers;

        $curl = curl_init($this->base . $path);
        curl_setopt_array($curl, $options);
        $raw = curl_exec($curl);
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        $error = curl_error($curl);
        unset($curl);

        if ($raw === false) {
            throw new ConfigException('Cannot reach the config server: ' . $error);
        }
        if ($status === 304 && $etag !== null) {
            return ['status' => 304];
        }
        $data = json_decode((string) $raw, true);
        if ($status < 200 || $status >= 300) {
            throw new ConfigException($data['error'] ?? "HTTP $status", $status);
        }
        if (!is_array($data)) {
            throw new ConfigException('The config server returned an invalid response', 502);
        }
        return ['status' => $status, 'etag' => $responseEtag, 'data' => $this->open($data, $method, $path, $nonce)];
    }
}
