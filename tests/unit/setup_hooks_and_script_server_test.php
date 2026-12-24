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

use Somethingwithproof\WordPress\Client\HttpResponse;
use Somethingwithproof\WordPress\Client\HttpTransport;
use Somethingwithproof\WordPress\Db\DbAdapter;
use Somethingwithproof\WordPress\Db\MemoryDbAdapter;
use Somethingwithproof\WordPress\Metrics\SiteMetrics;
use Somethingwithproof\WordPress\Pages;
use Somethingwithproof\WordPress\Schema;
use Somethingwithproof\WordPress\Settings;

beforeEach(function () {
		$GLOBALS['__wp_options']        = [];
		$GLOBALS['__wp_log']            = [];
		$GLOBALS['__wp_enabled']        = true;
		$GLOBALS['__wp_current_page']   = 'wordpress_view.php';
		$GLOBALS['__wp_allowed_realms'] = [];
		$_SESSION                       = [];
		wordpress_reset_runtime(new MemoryDbAdapter());
	});

it('metadata pages settings and realm inheritance', function () {
		$info = plugin_wordpress_version();
		expect($info['name'])->toBe('wordpress');
		expect($info['capabilities'])->toContain('remote_collect:1');
		expect(wordpress_php_supported())->toBeTrue();
		expect(wordpress_refuse_unsupported_php())->toBeFalse();

		expect(Pages::realms())->toHaveCount(3);
		expect(Pages::files())->toHaveCount(3);
		expect(Pages::navigation())->toHaveKey('wordpress_view.php:');
		expect(Settings::form())->toHaveKey('wordpress_vault_key_file');
		expect(Schema::tables())->toHaveKey('plugin_wordpress_sites');
		expect(Schema::tables())->toHaveKey('plugin_wordpress_secrets');

		$GLOBALS['menu']              = [];
		$GLOBALS['tabs']              = [];
		$GLOBALS['settings']          = [];
		$GLOBALS['__wp_current_page'] = 'index.php';
		wordpress_config_arrays();
		expect($GLOBALS['menu']['Utilities'])->toHaveKey('plugins/wordpress/wordpress_view.php');

		wordpress_config_settings();
		expect($GLOBALS['tabs'])->toHaveKey('wordpress');

		$nav = wordpress_draw_navigation_text([]);
		expect($nav)->toHaveKey('wordpress_admin.php:');

		// 3-tier realm inheritance: Admin > Operator > View.
		$GLOBALS['__wp_current_page'] = 'wordpress_view.php';
		$GLOBALS['user_auth_realm_filenames'] = [
			'wordpress_view.php'     => 101,
			'wordpress_operator.php' => 102,
			'wordpress_admin.php'    => 103,
		];
		$_SESSION['sess_user_id']       = 1;
		$GLOBALS['__wp_allowed_realms'] = [103];
		expect(wordpress_page_allowed())->toBeTrue();
		expect($GLOBALS['user_auth_realm_filenames']['wordpress_view.php'])->toBe(103);
		expect($GLOBALS['user_auth_realm_filenames']['wordpress_operator.php'])->toBe(103);
		expect(wordpress_page_start())->toBeTrue();

		// Operator inherits View.
		$GLOBALS['user_auth_realm_filenames'] = [
			'wordpress_view.php'     => 101,
			'wordpress_operator.php' => 102,
			'wordpress_admin.php'    => 103,
		];
		$GLOBALS['__wp_allowed_realms'] = [102];
		expect(wordpress_page_allowed())->toBeTrue();
		expect($GLOBALS['user_auth_realm_filenames']['wordpress_view.php'])->toBe(102);

		// Unauthenticated session defers view/operator realm access.
		$_SESSION = [];
		wordpress_auth_alternate_realms();
		expect($GLOBALS['user_auth_realm_filenames']['wordpress_view.php'])->toBe(-1);
	});

it('script server output and unknown fallback on error', function () {
		$repo = wordpress_repository();
		$repo->upsertSite([
			'slug'      => 'ss-alpha',
			'name'      => 'SS Alpha',
			'base_url'  => 'https://ss.example.com',
			'username'  => 'monitor',
			'poller_id' => 1,
		]);
		$repo->saveSnapshot(SiteMetrics::fromObservation([
			'slug'                  => 'ss-alpha',
			'siteName'              => 'SS Alpha',
			'url'                   => 'https://ss.example.com',
			'pollerId'              => 1,
			'wpVersion'             => '6.7.2',
			'ttfbMs'                => 225.5,
			'ttfbP95Ms'             => 225.5,
			'pluginsUpdatesPending' => 2,
			'themesUpdatesPending' => 0,
			'cronOverdueCount'      => 1,
			'autoloadBytes'         => 900000,
			'tlsExpiryDays'         => 41,
		], new Settings()));

		$out = ss_wordpress_stats(1);
		expect($out)->toBe('sites_total:1 sites_healthy:0 sites_degraded:1 sites_critical:0 updates_pending:2 cron_overdue_total:1 autoload_bloat_sites:1 ttfb_p95_ms:225.50 tls_min_expiry_days:41');

		// When database adapter throws, script server emits 'U' for every metric (never 0).
		$failingDb = new class implements DbAdapter {
			public function execute(string $sql, array $params = []): bool {
				throw new \RuntimeException('DB offline');
			}
			public function fetchCell(string $sql, array $params = []): mixed {
				throw new \RuntimeException('DB offline');
			}
			public function fetchRow(string $sql, array $params = []): ?array {
				throw new \RuntimeException('DB offline');
			}
			public function fetchAssoc(string $sql, array $params = []): array {
				throw new \RuntimeException('DB offline');
			}
		};

		wordpress_reset_runtime($failingDb);
		expect(ss_wordpress_stats(1))->toBe(ss_wordpress_stats_unknown());
	});

it('replicate out poller bottom and setup hooks', function () {
		$primaryDb = new MemoryDbAdapter();
		$remoteDb  = new MemoryDbAdapter();
		$transport = new class implements HttpTransport {
			public function get(string $url, array $headers, int $connectTimeout, int $readTimeout, int $maxBytes, bool $verifyTls, ?string $pinnedIp = null): HttpResponse {
				return new HttpResponse(200, '{"name":"Rep Site","wp_version":"6.7.2"}', [], 100.0, 110.0, 50);
			}
		};
		wordpress_reset_runtime($primaryDb, $transport);

		wordpress_repository()->upsertSite([
			'slug'      => 'remote-site',
			'name'      => 'Remote Site',
			'base_url'  => 'https://remote.example.com',
			'username'  => 'monitor',
			'poller_id' => 2,
		]);

		$repResult = wordpress_replicate_out([
			'class'            => 'all',
			'remote_poller_id' => 2,
			'remote_adapter'   => $remoteDb,
		]);
		expect($repResult['wordpress_replicated'])->toBe(1);

		// Poller bottom runs cleanly on poller 1 (0 sites on poller 1 -> fast no-op).
		wordpress_poller_bottom();
		$logMessages = array_column($GLOBALS['__wp_log'], 'message');
		$logText     = implode("\n", $logMessages);
		expect($logText)->toContain('polled=0');
		expect($logText)->not->toContain('Poller bottom skipped');

		// Hook wrappers do not echo $context keys.
		$checks = wordpress_doctor_register_checks(['mode' => 'run', 'plugin' => 'wordpress']);
		expect($checks)->toBeArray();
		expect($checks)->not->toHaveKey('mode');
		expect($checks)->toHaveCount(4);

		$debug = wordpress_doctor_register_debug_info(['plugin' => 'wordpress']);
		expect($debug)->toBeArray();
		expect($debug)->not->toHaveKey('plugin');
		expect($debug[0]['id'])->toBe('wordpress.overview');

		$api = wordpress_api_register_resources([]);
		expect($api)->toBeArray();
		expect($api)->toHaveCount(2);

		$cascBag = [];
		$cascReg = new class($cascBag) {
			/** @param list<array<string, mixed>> $bag */
			public function __construct(public array &$bag) {}
			/** @param array<string, mixed> $desc */
			public function register(array $desc): void {
				$this->bag[] = $desc;
			}
		};
		wordpress_casc_register_providers($cascReg);
		expect($cascBag)->toHaveCount(1);

		$mcpBag = [];
		$mcpReg = new class($mcpBag) {
			/** @param array<string, mixed> $bag */
			public function __construct(public array &$bag) {}
			/** @param array<string, mixed> $def */
			public function register(string $id, array $def): void {
				$this->bag[$id] = $def;
			}
		};
		wordpress_abilities_register($mcpReg);
		expect($mcpBag)->toHaveCount(3);
	});
