<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use CF\CloudFirewall;

// Offline by default. No session, network traffic or Cloudflare changes.
$firewall = new CloudFirewall();
$signals = $firewall->inspectInput(['comment' => 'Welcome to the community!']);
echo json_encode(['signals' => $signals, 'seconds' => $firewall->benchmark()], JSON_THROW_ON_ERROR), PHP_EOL;
