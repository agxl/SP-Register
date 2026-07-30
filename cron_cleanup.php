<?php

/**
 * Developer: Andy Goldau
 * © 2026 SP-Register by PanelLayer, a brand of Subdomain LTD and managed on behalf of GoMaKe UG. All rights reserved.
 *
 * DISCLAIMER: This software is provided "as is" without any warranty of any kind.
 * SP-Register is an independent software solution and is not affiliated with,
 * endorsed by, or sponsored by ScalaHosting or its affiliates.
 */

/**
 * Demo Mode Account Cleanup Script (Cronjob)
 * --------------------------------------------------
 * Deletes expired demo SPanel accounts created by SP-Register via the SPanel API (accounts/terminateaccount).
 *
 * Setup (add to crontab on your SPanel server):
 *   crontab -e
 *   Add the following line (runs every 30 minutes):
 *   * /30 * * * * php /home/YOUR_SP_USER/public_html/cron_cleanup.php >> /dev/null 2>&1
 */

// Prevent unauthorized direct HTTP access unless running via CLI or with valid CLI context
if (php_sapi_name() !== 'cli' && !defined('CRON_ALLOWED')) {
    header('HTTP/1.1 403 Forbidden');
    echo "Access denied. This script is intended to be run via command line (CLI cronjob).\n";
    exit(1);
}

// Set maximum execution time for batch account deletions
@set_time_limit(300);

// Load main configuration
$configPath = __DIR__ . '/config.php';
if (!is_file($configPath)) {
    echo "[" . date('Y-m-d H:i:s') . "] ERROR: Configuration file not found at $configPath\n";
    exit(1);
}
require_once $configPath;

// Check if Demo Mode is enabled
if (!defined('DEMO_MODE') || !DEMO_MODE) {
    echo "[" . date('Y-m-d H:i:s') . "] DEMO MODE IS DISABLED in config.php. Exiting.\n";
    exit(0);
}

$dataFile = defined('DEMO_ACCOUNTS_FILE') ? DEMO_ACCOUNTS_FILE : (__DIR__ . '/data/demo_accounts.json');

if (!is_file($dataFile)) {
    echo "[" . date('Y-m-d H:i:s') . "] No demo accounts file found ($dataFile). Nothing to clean up.\n";
    exit(0);
}

$raw      = file_get_contents($dataFile);
$accounts = json_decode((string) $raw, true);

if (!is_array($accounts) || empty($accounts)) {
    echo "[" . date('Y-m-d H:i:s') . "] Demo accounts list is empty. Nothing to clean up.\n";
    exit(0);
}

$now          = time();
$deletedCount = 0;
$keptCount    = 0;

echo "[" . date('Y-m-d H:i:s') . "] Starting demo accounts cleanup scan (" . count($accounts) . " accounts tracked)...\n";

foreach ($accounts as $username => $info) {
    $deleteAfter = (int) ($info['delete_after'] ?? 0);

    if ($now >= $deleteAfter) {
        echo "[" . date('Y-m-d H:i:s') . "] Account '$username' expired (Created: " . date('Y-m-d H:i:s', $info['created_at'] ?? 0) . "). Terminating via SPanel API...\n";

        // Build SPanel API request: accounts/terminateaccount
        $apiUrl = rtrim(SP_HOST, '/') . SP_API_PATH;
        $payload = http_build_query([
            'token'    => SP_API_TOKEN,
            'action'   => 'accounts/terminateaccount',
            'username' => $username,
        ]);

        $ch      = curl_init($apiUrl);
        $timeout = defined('SP_TIMEOUT') ? SP_TIMEOUT : 90;
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => SP_SSL_VERIFY,
            CURLOPT_SSL_VERIFYHOST => SP_SSL_VERIFY ? 2 : 0,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded'],
        ]);
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno    = curl_errno($ch);
        $errStr   = curl_error($ch);
        curl_close($ch);

        // SPanel returns JSON – parse the response
        $parsed = json_decode((string) $response, true);
        $isOk   = ($parsed['status'] ?? '') === 'success'
               || (is_string($response) && stripos($response, 'success') !== false);

        if ($isOk || $httpCode === 200) {
            $reason = is_string($parsed['data'] ?? null) ? $parsed['data'] : "HTTP $httpCode";
            echo "[" . date('Y-m-d H:i:s') . "] SUCCESS: Account '$username' deleted from SPanel ($reason).\n";
            unset($accounts[$username]);
            $deletedCount++;

            if (function_exists('auditLog')) {
                auditLog($username, $info['email'] ?? '', $info['domain'] ?? '', 'demo_cleanup', 'account_terminated');
            }
        } else {
            $reason = is_string($parsed['data'] ?? null)
                ? $parsed['data']
                : ($errStr ?: "HTTP $httpCode");
            echo "[" . date('Y-m-d H:i:s') . "] ERROR: Failed to delete account '$username' from SPanel: $reason (HTTP $httpCode)\n";
        }
    } else {
        $remainingMin = ceil(($deleteAfter - $now) / 60);
        echo "[" . date('Y-m-d H:i:s') . "] Account '$username' active ($remainingMin minutes remaining).\n";
        $keptCount++;
    }
}

// Save updated accounts list
file_put_contents($dataFile, json_encode($accounts, JSON_PRETTY_PRINT), LOCK_EX);

echo "[" . date('Y-m-d H:i:s') . "] Cleanup complete. Deleted: $deletedCount account(s), Active: $keptCount account(s).\n";
