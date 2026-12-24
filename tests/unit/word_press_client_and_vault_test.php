<?php
/*
 * SPDX-FileCopyrightText: 2026 Thomas Vincent <thomasvincent@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This file is part of plugin_wordpress, a plugin for Cacti.
 * https://github.com/somethingwithproof/plugin_wordpress
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 */

declare(strict_types=1);

namespace Somethingwithproof\WordPress\Tests\Unit;

use Somethingwithproof\WordPress\Client\CurlHttpTransport;
use Somethingwithproof\WordPress\Client\HttpResponse;
use Somethingwithproof\WordPress\Client\HttpTransport;
use Somethingwithproof\WordPress\Client\WordPressClient;
use Somethingwithproof\WordPress\Db\MemoryDbAdapter;
use Somethingwithproof\WordPress\Metrics\SiteMetrics;
use Somethingwithproof\WordPress\Security\OutboundGuard;
use Somethingwithproof\WordPress\Security\SecretVault;
use Somethingwithproof\WordPress\Security\SecurityException;
use Somethingwithproof\WordPress\Settings;

beforeEach(function () {
		$this->keyFileRaw = tempnam(sys_get_temp_dir(), 'wpraw_');
		file_put_contents($this->keyFileRaw, random_bytes(32));
		chmod($this->keyFileRaw, 0600);

		$this->keyFileB64 = tempnam(sys_get_temp_dir(), 'wpb64_');
		file_put_contents($this->keyFileB64, 'base64:' . base64_encode(random_bytes(32)));
		chmod($this->keyFileB64, 0600);
	});

afterEach(function () {
		foreach ([$this->keyFileRaw, $this->keyFileB64] as $f) {
			if ($f !== '' && is_file($f)) {
				@unlink($f);
			}
		}
	});

it('full read only site poll and parsers', function () {
		$capturedHeaders = [];
		$transport       = new class($capturedHeaders) implements HttpTransport {
			/** @param list<array<string, string>> $log */
			public function __construct(public array &$log) {}

			public function get(
				string $url,
				array $headers,
				int $connectTimeout,
				int $readTimeout,
				int $maxBytes,
				bool $verifyTls,
				?string $pinnedIp = null,
			): HttpResponse {
				$this->log[] = $headers;

				if (str_ends_with($url, '/wp-json/')) {
					return new HttpResponse(
						200,
						(string) json_encode([
							'name'       => 'Acme Marketing',
							'wp_version' => '6.7.2',
							'namespaces' => ['wp/v2', 'wp-site-health/v1', 'cacti-wp/v1'],
							'routes'     => ['/wp/v2/users' => ['namespace' => 'wp/v2']],
						]),
						['x-pingback' => 'https://wp.example.com/xmlrpc.php'],
						142.5,
						160.0,
						45
					);
				}

				if (str_contains($url, '/wp-site-health/v1/tests/background-updates')) {
					return new HttpResponse(200, (string) json_encode(['status' => 'good', 'label' => 'Background updates working']), [], 90.0, 100.0);
				}

				if (str_contains($url, '/wp-site-health/v1/tests/https-status')) {
					return new HttpResponse(200, (string) json_encode(['status' => 'recommended', 'label' => 'HSTS header missing']), [], 110.0, 120.0);
				}

				if (str_contains($url, '/wp-site-health/v1/tests/')) {
					return new HttpResponse(200, (string) json_encode(['status' => 'good', 'label' => 'OK']), [], 95.0, 105.0);
				}

				if (str_ends_with($url, '/directory-sizes')) {
					return new HttpResponse(200, (string) json_encode(['total_size' => ['raw' => 524288000]]), [], 80.0, 85.0);
				}

				if (str_ends_with($url, '/wp/v2/plugins')) {
					return new HttpResponse(
						200,
						(string) json_encode([
							['plugin' => 'akismet/akismet.php', 'status' => 'active', 'version' => '5.3.0', 'update' => ['version' => '5.3.5']],
							['plugin' => 'hello.php', 'status' => 'inactive', 'version' => '1.7.2', 'update_available' => false],
						]),
						[],
						120.0,
						130.0
					);
				}

				if (str_ends_with($url, '/wp/v2/themes')) {
					return new HttpResponse(
						200,
						(string) json_encode([
							['stylesheet' => 'twentytwentyfive', 'status' => 'active', 'version' => '1.0', 'new_version' => '1.1'],
							['stylesheet' => 'twentytwentyfour', 'status' => 'inactive', 'version' => '1.2', 'update_available' => false],
						]),
						[],
						105.0,
						115.0
					);
				}

				if (str_ends_with($url, '/cacti-wp/v1/telemetry')) {
					return new HttpResponse(
						200,
						(string) json_encode([
							'wp_cron'      => ['overdue_count' => 2, 'oldest_lag_seconds' => 420],
							'autoload'     => ['bytes' => 921600, 'rows' => 640],
							'object_cache' => ['hit_ratio_pct' => 96.8],
							'opcache'      => ['hit_ratio_pct' => 99.4, 'memory_used_pct' => 61.2],
							'php_fpm'      => ['active' => 6, 'idle' => 14, 'queued' => 0],
							'http'         => ['homepage_ttfb_ms' => 165.4, 'ttfb_p95_ms' => 240.0, 'error_rate_pct' => 0.4],
							'tls_expiry_days' => 24,
						]),
						[],
						88.0,
						92.0
					);
				}

				return new HttpResponse(404, '{}', [], 50.0, 55.0);
			}
		};

		$guard  = new OutboundGuard([], [], 5, 10, 2097152, true, static fn (string $h): array => ['93.184.216.34']);
		$client = new WordPressClient($transport, $guard, 'Cacti-Plugin-WordPress/0.1.0', new Settings());

		$metrics = $client->pollSite([
			'slug'     => 'acme-mkt',
			'name'     => 'Acme',
			'base_url' => 'https://wp.example.com',
			'username' => 'cacti-readonly',
		], 'AbCd 1234 EfGh 5678 IjKl 9012');

		expect($metrics->slug)->toBe('acme-mkt');
		expect($metrics->siteName)->toBe('Acme Marketing');
		expect($metrics->wpVersion)->toBe('6.7.2');
		expect($metrics->status)->toBe(SiteMetrics::STATUS_DEGRADED);
		expect($metrics->siteHealthGood)->toBe(4);
		expect($metrics->siteHealthRecommended)->toBe(1);
		expect($metrics->siteHealthCritical)->toBe(0);
		expect($metrics->pluginsActive)->toBe(1);
		expect($metrics->pluginsInactive)->toBe(1);
		expect($metrics->pluginsUpdatesPending)->toBe(1);
		expect($metrics->themesActive)->toBe(1);
		expect($metrics->themesUpdatesPending)->toBe(1);
		expect($metrics->cronOverdueCount)->toBe(2);
		expect($metrics->autoloadBytes)->toBe(921600);
		expect($metrics->autoloadSeverity())->toBe('warning');
		expect($metrics->cronSeverity())->toBe('warning');
		expect($metrics->tlsSeverity())->toBe('warning');
		expect($metrics->objectCacheHitRatio)->toBe(96.8);
		expect($metrics->opcacheHitRatio)->toBe(99.4);
		expect($metrics->phpFpmActive)->toBe(6);
		expect($metrics->xmlrpcExposed)->toBeTrue();
		expect($metrics->restUsersExposed)->toBeTrue();

		expect($capturedHeaders)->not->toBeEmpty();
		expect($capturedHeaders[0]['User-Agent'])->toBe('Cacti-Plugin-WordPress/0.1.0');
		expect($capturedHeaders[0]['Authorization'])->toStartWith('Basic ');
	});

it('client handles discovery failure and security block gracefully', function () {
		$transport = new class implements HttpTransport {
			public function get(string $url, array $headers, int $connectTimeout, int $readTimeout, int $maxBytes, bool $verifyTls, ?string $pinnedIp = null): HttpResponse {
				return new HttpResponse(503, 'Service Unavailable', [], 310.0, 320.0, 12);
			}
		};

		$guard  = new OutboundGuard([], [], 5, 10, 2097152, true, static fn (string $h): array => $h === 'down.example.com' ? ['93.184.216.34'] : ['127.0.0.1']);
		$client = new WordPressClient($transport, $guard);

		$down = $client->pollSite(['slug' => 'down-site', 'name' => 'Down', 'base_url' => 'https://down.example.com']);
		expect($down->status)->toBe(SiteMetrics::STATUS_UNREACHABLE);
		expect($down->lastError)->toContain('503');
		expect($down->tlsExpiryDays)->toBe(12);

		$blocked = $client->pollSite(['slug' => 'ssrf-site', 'name' => 'SSRF', 'base_url' => 'https://local.example.com']);
		expect($blocked->status)->toBe(SiteMetrics::STATUS_UNREACHABLE);
		expect(strtolower($blocked->lastError))->toContain('blocked');
	});

it('core inventory reports activation without claiming update availability', function () {
		$plugins = WordPressClient::parsePluginsPayload('[{"plugin":"example/example","status":"active","version":"1.0"}]');
		$themes = WordPressClient::parseThemesPayload('[{"stylesheet":"example","status":"inactive","version":"1.0"}]');
		expect($plugins['active'])->toBe(1);
		expect($themes['inactive'])->toBe(1);
		expect($plugins['updatesPending'])->toBeNull();
		expect($themes['updatesPending'])->toBeNull();
		expect(WordPressClient::parsePluginsPayload('[]')['updatesPending'])->toBe(0);
		expect(WordPressClient::parseThemesPayload('[null]')['active'])->toBeNull();
		expect(WordPressClient::parsePluginsPayload('{}')['updatesPending'])->toBeNull();
	});

it('unavailable inventory remains unknown on areachable site', function () {
		$transport = new class implements HttpTransport {
			public function get(string $url, array $headers, int $connectTimeout, int $readTimeout, int $maxBytes, bool $verifyTls, ?string $pinnedIp = null): HttpResponse {
				if (str_ends_with($url, '/wp-json/')) {
					return new HttpResponse(200, '{"name":"Demo","namespaces":["wp/v2"],"routes":{"/wp/v2":{"namespace":"wp/v2"}}}');
				}
				if (str_ends_with($url, '/wp/v2/themes')) {
					return new HttpResponse(200, '[]');
				}
				return new HttpResponse(403, '{}');
			}
		};
		$client = new WordPressClient($transport, new OutboundGuard(dnsResolver: static fn (string $host): array => ['93.184.216.34']));
		$snapshot = $client->pollSite(['slug' => 'demo', 'base_url' => 'https://demo.example.com', 'username' => 'monitor'], 'invalid-fixture');
		expect($snapshot->status)->not->toBe(SiteMetrics::STATUS_UNREACHABLE);
		expect($snapshot->pluginsActive)->toBeNull();
		expect($snapshot->themesActive)->toBe(0);
		expect($snapshot->totalUpdatesPending())->toBeNull();
		$repository = new \Somethingwithproof\WordPress\Repository\SiteRepository(new MemoryDbAdapter());
		expect($repository->saveSnapshot($snapshot))->toBeTrue();
		expect($repository->findSnapshot('demo')?->pluginsActive)->toBeNull();
	});

it('secret vault supports raw and base64 keyfiles and lifecycle', function () {
		$db = new MemoryDbAdapter();

		foreach ([$this->keyFileRaw, $this->keyFileB64] as $kf) {
			$vault  = new SecretVault($db, $kf);
			$health = $vault->healthStatus();
			expect($health['configured'])->toBeTrue();
			expect($health['readable'])->toBeTrue();
			expect($health['permissionsOk'])->toBeTrue();
			expect(strlen($health['keyFingerprint']))->toBe(16);

			expect($vault->store('site-alpha', 'Pass 1111 2222 3333 4444 5555'))->toBeTrue();
			expect($vault->hasSecret('site-alpha'))->toBeTrue();
			expect($vault->retrieve('site-alpha'))->toBe('Pass 1111 2222 3333 4444 5555');
			expect($vault->countStoredSecrets())->toBe(1);
			expect($vault->delete('site-alpha'))->toBeTrue();
			expect($vault->hasSecret('site-alpha'))->toBeFalse();
			expect($vault->retrieve('site-alpha'))->toBeNull();
		}

		// Missing keyfile reports unconfigured/unhealthy cleanly.
		$unconfigured = new SecretVault($db, '');
		expect($unconfigured->healthStatus()['configured'])->toBeFalse();

		$missing = new SecretVault($db, '/nonexistent/path/keyfile.key');
		expect($missing->healthStatus()['readable'])->toBeFalse();

		// Invalid envelope / empty plaintext throw SecurityException.
		$vault = new SecretVault($db, $this->keyFileRaw);

		try {
			$vault->encrypt('site-alpha', '');
			$this->fail('Expected empty plaintext rejection');
		} catch (SecurityException) {
			$this->addToAssertionCount(1);
		}

		expect(static function () use ($vault): void {
			$vault->decrypt('site-alpha', 'v1:bad:envelope');
		})->toThrow(SecurityException::class);
	});

it('parser helpers and cert expiry extraction', function () {
		$resp = new HttpResponse(200, 'abc', ['content-type' => 'application/json']);
		expect($resp->bytes())->toBe(3);
		expect($resp->header('Content-Type'))->toBe('application/json');
		expect($resp->header('X-Missing'))->toBeNull();

		$disc = WordPressClient::parseDiscoveryPayload(
			(string) json_encode(['name' => 'Blog', 'generator' => 'WordPress 6.6.1', 'authentication' => ['xmlrpc' => true]]),
			[]
		);
		expect($disc['wpVersion'])->toBe('6.6.1');
		expect($disc['xmlrpcExposed'])->toBeTrue();

		$discHeader = WordPressClient::parseDiscoveryPayload('{}', ['x-wp-version' => '6.5.4']);
		expect($discHeader['wpVersion'])->toBe('6.5.4');

		$critHealth = WordPressClient::parseSiteHealthTestPayload((string) json_encode(['status' => 'critical', 'label' => 'PHP outdated']));
		expect($critHealth['critical'])->toBe(1);
		$unkHealth  = WordPressClient::parseSiteHealthTestPayload('not-json');
		expect($unkHealth['status'])->toBe('unknown');

		$dirSum = WordPressClient::parseDirectorySizesPayload((string) json_encode([
			'wordpress_size' => ['raw' => 1000],
			'uploads_size'   => ['raw' => 2500],
		]));
		expect($dirSum)->toBe(3500);

		$future = gmdate('M d H:i:s Y', time() + (20 * 86400)) . ' GMT';
		$days   = CurlHttpTransport::extractTlsExpiryDays([['Expire date' => $future]]);
		expect($days)->not->toBeNull();
		expect($days)->toBeGreaterThanOrEqual(19);
		expect(CurlHttpTransport::extractTlsExpiryDays([]))->toBeNull();
	});
