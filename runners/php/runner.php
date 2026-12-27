<?php
// Runs PHP JWT libraries over the test cases. Protocol: see runners/README.md.

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

// PHP reports some problems as warnings; keep them out of the JSON on stdout.
ini_set('display_errors', 'stderr');

$job = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
$key = new Key($job['secret'], $job['alg']);

$results = [];
foreach ($job['cases'] as $case) {
    try {
        $claims = json_encode(JWT::decode($case['token'], $key), JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
        $results[$case['id']] = ['ok' => true, 'claims' => $claims];
    } catch (Throwable $e) {
        $error = mb_scrub(get_class($e) . ': ' . $e->getMessage());
        $results[$case['id']] = ['ok' => false, 'error' => mb_substr($error, 0, 200)];
    }
}

echo json_encode([[
    'parser' => 'firebase/php-jwt',
    'mode' => 'verify',
    'lang' => 'php',
    'version' => ltrim(InstalledVersions::getPrettyVersion('firebase/php-jwt'), 'v'),
    'results' => (object) $results,
]], JSON_THROW_ON_ERROR);
