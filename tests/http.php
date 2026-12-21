<?php

require __DIR__ . '/../vendor/autoload.php';

$fw = new CF\CloudFirewall();
$fw->sqlInjectionBlock();
$fw->xssInjectionBlock();
if (isset($_GET['session'])) {
    $fw->cookieStealBlock();
    $fw->antiFlood(1, 1, 5);
}
echo 'ok';
