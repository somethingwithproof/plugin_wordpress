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

namespace Somethingwithproof\WordPress\Tests\Integration;

use Somethingwithproof\WordPress\Metrics\SiteMetrics;
use Somethingwithproof\WordPress\Pages;
use Somethingwithproof\WordPress\Schema;
use Somethingwithproof\WordPress\Settings;

it('schema hooks realms vault snapshots and script server on live maria db', function () {
		$schema = new Schema(false);
		expect($schema->isCurrent())->toBeTrue();
		expect($schema->hooksRegistered())->toBeTrue();

		// Repeated upgrade is idempotent.
		expect(plugin_wordpress_upgrade())->toBeTrue();

		$realmCount = (int) db_fetch_cell_prepared('SELECT COUNT(*) FROM plugin_realms WHERE plugin = ?', ['wordpress']);
		expect($realmCount)->toBe(count(Pages::realms()));

		$priorSettings = wordpress_settings();
		$keyFile       = tempnam(sys_get_temp_dir(), 'cacti_wp_ci_key_');
		expect($keyFile)->toBeString();
		file_put_contents($keyFile, bin2hex(random_bytes(32)));
		chmod($keyFile, 0600);

		try {
			$updated = Settings::fromRow([
				'wordpress_vault_key_file'      => $keyFile,
				'wordpress_poll_interval'       => 300,
				'wordpress_default_apdex_t_ms'  => 500,
				'wordpress_autoload_warn_bytes' => 819200,
				'wordpress_autoload_crit_bytes' => 2097152,
			]);
			expect(wordpress_save_settings($updated))->toBeTrue();
			expect(wordpress_settings()->vaultKeyFile)->toBe($keyFile);

			$repo  = wordpress_repository();
			$vault = wordpress_vault();

			expect($repo->upsertSite([
				'slug'      => 'ci-wp-site',
				'name'      => 'CI WordPress Site',
				'base_url'  => 'https://ci-wp.example.com',
				'username'  => 'cacti-monitor',
				'poller_id' => 1,
				'enabled'   => true,
			]))->toBeTrue();
			expect($vault->store('ci-wp-site', 'AbCd 1234 EfGh 5678 IjKl 9012'))->toBeTrue();
			expect($vault->retrieve('ci-wp-site'))->toBe('AbCd 1234 EfGh 5678 IjKl 9012');

			$snapshot = SiteMetrics::fromObservation([
				'slug'                   => 'ci-wp-site',
				'siteName'               => 'CI WordPress Site',
				'url'                    => 'https://ci-wp.example.com',
				'pollerId'               => 1,
				'wpVersion'              => '6.7.2',
				'ttfbMs'                 => 180.5,
				'ttfbP95Ms'              => 210.0,
				'apdexTMs'               => 500,
				'ttfbSamples'            => [180.5, 195.0, 210.0],
				'siteHealthGood'         => 5,
				'siteHealthRecommended'  => 0,
				'siteHealthCritical'     => 0,
				'pluginsActive'          => 14,
				'pluginsUpdatesPending'  => 0,
				'themesActive'           => 1,
				'themesUpdatesPending'   => 0,
				'cronOverdueCount'       => 0,
				'cronOldestLagSeconds'   => 0,
				'autoloadBytes'          => 245760,
				'autoloadRows'           => 312,
				'objectCacheHitRatio'    => 97.4,
				'opcacheHitRatio'        => 99.1,
				'opcacheMemoryUsedPct'   => 48.2,
				'tlsExpiryDays'          => 64,
				'httpErrorRatePct'       => 0.1,
			], $updated);

			expect($repo->saveSnapshot($snapshot))->toBeTrue();
			$loaded = $repo->findSnapshot('ci-wp-site');
			expect($loaded)->not->toBeNull();
			expect($loaded->status)->toBe(SiteMetrics::STATUS_HEALTHY);
			expect($loaded->tlsExpiryDays)->toBe(64);

			// Verify script-server output against live MariaDB snapshot using exact token matching.
			$ssOut   = ss_wordpress_stats(1);
			$metrics = [];

			foreach (preg_split('/\s+/', trim($ssOut)) ?: [] as $token) {
				$parts = explode(':', $token, 2);

				if (count($parts) === 2) {
					$metrics[$parts[0]] = $parts[1];
				}
			}

			expect($metrics['sites_total'] ?? null)->toBe('1');
			expect($metrics['sites_healthy'] ?? null)->toBe('1');
			expect($metrics['tls_min_expiry_days'] ?? null)->toBe('64');

			// Verify canonical ecosystem hooks.
			$checks = wordpress_doctor_register_checks(['mode' => 'run', 'plugin' => 'wordpress']);
			expect($checks)->toBeArray();
			expect($checks)->toHaveCount(4);

			foreach ($checks as $check) {
				expect($check['plugin'])->toBe('wordpress');
				expect($check['status'])->toBe('ok');
			}

			$debug = wordpress_doctor_register_debug_info(['plugin' => 'wordpress']);
			expect($debug)->toBeArray();
			expect($debug)->toHaveCount(1);
			expect($debug[0]['id'])->toBe('wordpress.overview');
			expect(json_encode($debug, JSON_THROW_ON_ERROR))->not->toContain('AbCd 1234');

			$resources = wordpress_api_register_resources([]);
			expect($resources)->toBeArray();
			expect($resources)->toHaveCount(2);
			expect($resources[0]['collection'])->toBe('wordpressSites');
			expect($resources[1]['collection'])->toBe('wordpressHealth');
		} finally {
			wordpress_repository()->deleteSite('ci-wp-site');
			wordpress_vault()->delete('ci-wp-site');
			wordpress_save_settings($priorSettings);
			@unlink($keyFile);
		}
	});
