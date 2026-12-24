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
use Somethingwithproof\WordPress\Client\WordPressClient;
use Somethingwithproof\WordPress\Db\MemoryDbAdapter;
use Somethingwithproof\WordPress\Metrics\AdaptivePollerSizer;
use Somethingwithproof\WordPress\Metrics\FleetAnalyzer;
use Somethingwithproof\WordPress\Metrics\SiteMetrics;
use Somethingwithproof\WordPress\Poller\FleetPoller;
use Somethingwithproof\WordPress\Repository\SiteRepository;
use Somethingwithproof\WordPress\Security\OutboundGuard;
use Somethingwithproof\WordPress\Security\SecretVault;
use Somethingwithproof\WordPress\Settings;

it('fleet analyzer apdex mad anomalies bloat cron tls and thold templates', function () {
		$settings = new Settings();
		$sites    = [];

		// 18 normal healthy sites around 140-180ms TTFB.
		for ($i = 1; $i <= 18; $i++) {
			$sites[] = SiteMetrics::fromObservation([
				'slug'          => sprintf('wp-%02d', $i),
				'siteName'      => 'Site ' . $i,
				'url'           => sprintf('https://wp-%02d.example.com', $i),
				'wpVersion'     => '6.7.2',
				'pluginsUpdatesPending' => 0,
				'themesUpdatesPending' => 0,
				'ttfbMs'        => 140.0 + ($i * 2.0),
				'ttfbP95Ms'     => 160.0 + ($i * 2.0),
				'autoloadBytes' => 250000,
				'autoloadRows'  => 240,
				'tlsExpiryDays' => 60,
			], $settings);
		}

		// 1 degraded site with autoload warning (>800 KiB), cron overdue, pending updates, TLS warn, and MAD latency spike.
		$sites[] = SiteMetrics::fromObservation([
			'slug'                  => 'wp-slow-bloat',
			'siteName'              => 'Slow Bloat',
			'url'                   => 'https://slow.example.com',
			'wpVersion'             => '6.6.2',
			'ttfbMs'                => 1850.0,
			'ttfbP95Ms'             => 2200.0,
			'autoloadBytes'         => 1100000,
			'autoloadRows'          => 920,
			'cronOverdueCount'      => 4,
			'cronOldestLagSeconds'  => 1200,
			'pluginsUpdatesPending' => 3,
			'themesUpdatesPending'  => 1,
			'tlsExpiryDays'         => 18,
		], $settings);

		// 1 critical site with >2 MiB autoload bloat, critical Site Health, and imminent TLS expiry (<=7d).
		$sites[] = SiteMetrics::fromObservation([
			'slug'                  => 'wp-crit',
			'siteName'              => 'Crit Site',
			'url'                   => 'https://crit.example.com',
			'wpVersion'             => '6.5.5',
			'ttfbMs'                => 3100.0,
			'ttfbP95Ms'             => 3400.0,
			'siteHealthCritical'    => 1,
			'autoloadBytes'         => 3145728,
			'autoloadRows'          => 1800,
			'cronOverdueCount'      => 30,
			'cronOldestLagSeconds'  => 5000,
			'pluginsUpdatesPending' => 0,
			'themesUpdatesPending' => 0,
			'tlsExpiryDays'         => 4,
		], $settings);

		$analysis = (new FleetAnalyzer($settings))->analyze($sites);

		expect($analysis['counts']['sites_total'])->toBe(20);
		expect($analysis['counts']['sites_healthy'])->toBe(18);
		expect($analysis['counts']['sites_degraded'])->toBe(1);
		expect($analysis['counts']['sites_critical'])->toBe(1);
		expect($analysis['counts']['updates_pending'])->toBe(4);
		expect($analysis['counts']['cron_overdue_total'])->toBe(34);
		expect($analysis['counts']['autoload_bloat_sites'])->toBe(2);
		expect($analysis['counts']['autoload_warn_sites'])->toBe(1);
		expect($analysis['counts']['autoload_crit_sites'])->toBe(1);
		expect($analysis['counts']['tls_min_expiry_days'])->toBe(4);

		expect($analysis['apdex']['score'])->toBeGreaterThan(0.85);
		expect($analysis['latency']['anomalyCount'])->toBeGreaterThanOrEqual(2);
		expect($analysis['latency']['anomalies'][0]['slug'])->toBe('wp-crit');
		expect($analysis['autoloadBloat'][0]['slug'])->toBe('wp-crit');
		expect($analysis['tlsExpiring'][0]['slug'])->toBe('wp-crit');
		expect($analysis['updateDrift']['latestWpVersion'])->toBe('6.7.2');
		expect($analysis['updateDrift']['sitesBehindCore'])->toBe(2);

		$templates = FleetAnalyzer::tholdTemplates($settings);
		expect($templates)->toHaveCount(6);
		expect($templates[0]['metricField'])->toBe('ttfb_p95_ms');
	});

it('confirmed updates remain visible with partial inventory', function () {
		$byCount = SiteMetrics::fromObservation(['pluginsUpdatesPending' => 1]);
		$byDrift = SiteMetrics::fromObservation(['details' => ['themeDrift' => [['slug' => 'example']]]]);
		$complete = SiteMetrics::fromObservation(['pluginsUpdatesPending' => 0, 'themesUpdatesPending' => 0]);
		expect($byCount->status)->toBe(SiteMetrics::STATUS_DEGRADED);
		expect($byDrift->status)->toBe(SiteMetrics::STATUS_DEGRADED);
		expect($complete->status)->toBe(SiteMetrics::STATUS_HEALTHY);
		$fleet = (new FleetAnalyzer())->analyze([$byCount, $byDrift, $complete]);
		expect($fleet['updateDrift']['sitesWithUpdates'])->toBe(2);
		expect($fleet['updateDrift']['totalPending'])->toBeNull();
		expect($fleet['counts']['updates_pending'])->toBeNull();
	});

it('adaptive poller sizer littles law codel and sharding', function () {
		$sizer = new AdaptivePollerSizer();

		// 600 sites / 300s = 2 sites/sec; W = 2.0s => L = 4.0 * 1.25 = 5.0
		$steady = $sizer->size(600, 300, 2000.0, 50.0, [], 500, 2, 32);
		expect($steady['codelState'])->toBe('steady');
		expect($steady['recommendedConcurrency'])->toBeGreaterThanOrEqual(5);
		expect($steady['arrivalRatePerSec'])->toBe(2.0);

		// CoDel standing delay breach triggers inverse-sqrt backoff.
		$backoff1 = $sizer->size(600, 300, 2000.0, 900.0, ['recommendedConcurrency' => 16, 'ewmaLatencyMs' => 2000.0, 'codelDropCount' => 1], 500, 2, 32);
		expect($backoff1['codelState'])->toBe('backoff');
		expect($backoff1['codelDropCount'])->toBe(2);
		expect($backoff1['recommendedConcurrency'])->toBeLessThan(16);

		// Deterministic sharding covers 100% of sites with zero overlap across 4 shards.
		$inventory = [];

		for ($i = 1; $i <= 40; $i++) {
			$inventory[] = ['slug' => 'site-' . $i];
		}

		$seen = [];

		for ($k = 1; $k <= 4; $k++) {
			$part = AdaptivePollerSizer::shardSites($inventory, $k, 4);

			foreach ($part as $item) {
				$seen[] = (string) $item['slug'];
			}
		}

		sort($seen);
		expect(array_unique($seen))->toHaveCount(40);

		$parsed = AdaptivePollerSizer::parseShardSpec('2/4');
		expect($parsed)->toBe(['index' => 2, 'count' => 4]);

		expect(static function (): void {
			AdaptivePollerSizer::parseShardSpec('5/4');
		})->toThrow(\InvalidArgumentException::class);
	});

it('fleet poller persists snapshots and poller state', function () {
		$db      = new MemoryDbAdapter();
		$repo    = new SiteRepository($db);
		$keyFile = tempnam(sys_get_temp_dir(), 'wppoll_');
		file_put_contents($keyFile, bin2hex(random_bytes(32)));
		chmod($keyFile, 0600);

		try {
			$vault    = new SecretVault($db, $keyFile);
			$settings = new Settings(codelTargetMs: 10, vaultKeyFile: $keyFile);

			$repo->upsertSite([
				'slug'      => 'shop-us',
				'name'      => 'Shop US',
				'base_url'  => 'https://shop.example.com',
				'username'  => 'monitor',
				'poller_id' => 1,
				'enabled'   => true,
			]);
			$repo->upsertSite([
				'slug'      => 'blog-eu',
				'name'      => 'Blog EU',
				'base_url'  => 'https://eu.example.com',
				'username'  => 'monitor',
				'poller_id' => 2,
				'enabled'   => true,
			]);
			$vault->store('shop-us', 'AbCd 1111 EfGh 2222 IjKl 3333');

			$transport = new class implements HttpTransport {
				public function get(string $url, array $headers, int $connectTimeout, int $readTimeout, int $maxBytes, bool $verifyTls, ?string $pinnedIp = null): HttpResponse {
					if (str_ends_with($url, '/wp-json/')) {
						usleep(20_000);
						return new HttpResponse(200, '{"name":"Shop US","wp_version":"6.7.2","namespaces":["wp/v2"]}', [], 120.0, 140.0, 75);
					}

					return new HttpResponse(404, '{}', [], 50.0, 55.0);
				}
			};

			$guard  = new OutboundGuard([], [], 5, 10, 2097152, true, static fn (string $h): array => ['93.184.216.34']);
			$client = new WordPressClient($transport, $guard, $settings->userAgent, $settings);
			$poller = new FleetPoller($repo, $vault, $client, new AdaptivePollerSizer(), $settings);

			$run = $poller->pollFleet(1, 1, 1, false);
			expect($run['polled'])->toBe(1);
			expect($run['healthy'])->toBe(1);

			$snaps = $repo->loadSnapshots(1);
			expect($snaps)->toHaveCount(1);
			expect($snaps[0]->slug)->toBe('shop-us');

			$pollerState = $repo->loadPollerState(1);
			expect($pollerState['lastRunSites'])->toBe(1);
			expect($pollerState['recommendedConcurrency'])->toBeGreaterThanOrEqual(2);

			$repo->upsertSite([
				'slug' => 'shop-west', 'name' => 'Shop West', 'base_url' => 'https://west.example.com',
				'poller_id' => 1, 'enabled' => true, 'username' => 'monitor',
			]);
			$secondRun = $poller->pollFleet(1);
			expect($secondRun['polled'])->toBe(2);
			expect($secondRun['sizing']['standingDelayMs'])->toBeGreaterThanOrEqual(10.0);
			expect($secondRun['sizing']['codelState'])->toBe('backoff');

			$repo->upsertSite([
				'slug' => 'shop-north', 'name' => 'North', 'base_url' => 'https://north.example.com',
				'poller_id' => 1, 'enabled' => true, 'username' => 'monitor',
			]);
			$limited = $poller->pollFleet(1);
			expect($limited['polled'])->toBe(2);
			expect($limited['skipped'])->toBe(1);
			expect($limited['snapshots'][0]->slug)->toBe('shop-north');

			$repo->savePollerState(1, 3, 100.0, 120.0, 4, 2, 200.0, 1, 2);
			$shardState = $repo->loadPollerState(1, 1, 2);
			$poller->pollFleet(1, 2, 2);
			expect($repo->loadPollerState(1, 1, 2))->toBe($shardState);
			expect($repo->loadPollerState(1, 1, 3)['codelDropCount'])->toBe(0);
			expect($repo->loadPollerState(1)['codelDropCount'])->toBe($limited['sizing']['codelDropCount']);

			$probe = $poller->probeSite('shop-us', false);
			expect($probe)->not->toBeNull();
			expect($probe->status)->toBe(SiteMetrics::STATUS_HEALTHY);
			expect($poller->probeSite('missing-site', false))->toBeNull();
		} finally {
			@unlink($keyFile);
		}
	});
