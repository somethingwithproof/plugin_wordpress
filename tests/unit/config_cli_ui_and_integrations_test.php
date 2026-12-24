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

use Somethingwithproof\WordPress\Cli\CliRunner;
use Somethingwithproof\WordPress\Client\HttpResponse;
use Somethingwithproof\WordPress\Client\HttpTransport;
use Somethingwithproof\WordPress\Client\WordPressClient;
use Somethingwithproof\WordPress\Config\ConfigSchema;
use Somethingwithproof\WordPress\Config\YamlXmlCodec;
use Somethingwithproof\WordPress\Db\MemoryDbAdapter;
use Somethingwithproof\WordPress\Integration\ApiResources;
use Somethingwithproof\WordPress\Integration\CascProvider;
use Somethingwithproof\WordPress\Integration\DoctorChecks;
use Somethingwithproof\WordPress\Integration\McpAbilities;
use Somethingwithproof\WordPress\Metrics\AdaptivePollerSizer;
use Somethingwithproof\WordPress\Metrics\FleetAnalyzer;
use Somethingwithproof\WordPress\Metrics\SiteMetrics;
use Somethingwithproof\WordPress\Poller\FleetPoller;
use Somethingwithproof\WordPress\Repository\SiteRepository;
use Somethingwithproof\WordPress\Schema;
use Somethingwithproof\WordPress\Security\OutboundGuard;
use Somethingwithproof\WordPress\Security\SecretVault;
use Somethingwithproof\WordPress\Settings;
use Somethingwithproof\WordPress\Ui\CsrfGuard;
use Somethingwithproof\WordPress\Ui\PagesRenderer;

function wm_test_config_cli_ui_and_integrations_test_assertSchemaClosedAndBounded(array $schema, string $path) {
		$allowedTypes = ['string', 'integer', 'number', 'boolean', 'array', 'object', 'null'];
		$rawType      = $schema['type'] ?? null;

		if (is_string($rawType)) {
			expect($allowedTypes)->toContain($rawType);
			$type = $rawType;
		} elseif (is_array($rawType) && $rawType !== [] && array_is_list($rawType)) {
			foreach ($rawType as $t) {
				expect($t)->toBeString();
				expect($allowedTypes)->toContain($t);
			}

			$type = $rawType[0];
		} else {
			test()->fail($path . ' must declare a valid JSON Schema type string or non-empty list of type strings.');
		}

		if ($type === 'object') {
			expect($schema)->toHaveKey('properties');
			expect($schema['additionalProperties'] ?? null)->toBeFalse();
			$props = is_array($schema['properties']) ? $schema['properties'] : (array) $schema['properties'];

			foreach ((array) ($schema['required'] ?? []) as $req) {
				expect($props)->toHaveKey((string) $req);
			}

			foreach ($props as $k => $prop) {
				if (is_array($prop)) {
					wm_test_config_cli_ui_and_integrations_test_assertSchemaClosedAndBounded($prop, $path . '.' . $k);
				}
			}
		}

		if ($type === 'array') {
			expect($schema)->toHaveKey('items');
			expect($schema['items'])->toBeArray();
			expect($schema)->toHaveKey('maxItems');
			expect($schema['maxItems'])->toBeInt();
			expect($schema['maxItems'])->toBeGreaterThanOrEqual(0);

			wm_test_config_cli_ui_and_integrations_test_assertSchemaClosedAndBounded($schema['items'], $path . '[]');
		}
	}

it('yaml xml round trip validation and cli plan apply flow', function () {
		$db       = new MemoryDbAdapter();
		$repo     = new SiteRepository($db);
		$settings = new Settings(pollInterval: 300, defaultApdexTMs: 500);
		$saved    = $settings;

		$repo->upsertSite([
			'slug'     => 'docs-wp',
			'name'     => 'Docs Portal',
			'base_url' => 'https://docs.example.com',
			'username' => 'cacti-ro',
		]);

		$transport = new class implements HttpTransport {
			public function get(string $url, array $headers, int $connectTimeout, int $readTimeout, int $maxBytes, bool $verifyTls, ?string $pinnedIp = null): HttpResponse {
				return new HttpResponse(200, '{"name":"Docs Portal","wp_version":"6.7.2","namespaces":["wp/v2"]}', [], 95.0, 105.0, 60);
			}
		};

		$guard  = new OutboundGuard([], [], 5, 10, 2097152, true, static fn (string $h): array => ['93.184.216.34']);
		$poller = new FleetPoller($repo, new SecretVault($db, ''), new WordPressClient($transport, $guard), new AdaptivePollerSizer(), $settings);

		$runner = new CliRunner(
			static function () use (&$saved): Settings {
				return $saved;
			},
			static function (Settings $next) use (&$saved): bool {
				$saved = $next;

				return true;
			},
			$repo,
			$poller
		);

		$yamlOut = $runner->run(['export', '--format=yaml']);
		expect($yamlOut['exitCode'])->toBe(0);
		expect($yamlOut['stdout'])->toContain('vault:wordpress:docs-wp');

		$xmlOut = $runner->run(['export', '--format=xml']);
		expect($xmlOut['exitCode'])->toBe(0);
		expect($xmlOut['stdout'])->toContain('<wordpressFleetConfig');
		expect($runner->run(['validate'], $xmlOut['stdout'])['exitCode'])->toBe(0);

		// Modify exported YAML to change poll interval and add a second site.
		$desiredYaml = str_replace('wordpress_poll_interval: 300', 'wordpress_poll_interval: 600', $yamlOut['stdout']);
		$planRes     = $runner->run(['plan', '--format=json'], $desiredYaml);
		expect($planRes['exitCode'])->toBe(0);
		$planData = json_decode($planRes['stdout'], true, 512, JSON_THROW_ON_ERROR);
		expect($planData['changes'])->toBe(1);
		$planHash = (string) $planData['planHash'];

		// Refuses apply without --confirm or with wrong hash.
		expect($runner->run(['apply'], $desiredYaml)['exitCode'])->toBe(2);
		expect($runner->run(['apply', '--confirm=deadbeef'], $desiredYaml)['exitCode'])->toBe(1);

		// Succeeds with exact PLAN_HASH.
		$applyRes = $runner->run(['apply', '--confirm=' . $planHash], $desiredYaml);
		expect($applyRes['exitCode'])->toBe(0);
		expect($saved->pollInterval)->toBe(600);

		// Health and probe CLI subcommands.
		$probeRes = $runner->run(['probe', '--site=docs-wp', '--persist=1', '--format=text']);
		expect($probeRes['exitCode'])->toBe(0);
		expect($probeRes['stdout'])->toContain('site=docs-wp');

		$healthText = $runner->run(['health', '--format=text']);
		expect($healthText['exitCode'])->toBe(0);
		expect($healthText['stdout'])->toContain('sites_total=1');

		$healthJson = $runner->run(['health', '--format=json']);
		expect($healthJson['exitCode'])->toBe(0);
		expect($runner->run(['help'])['exitCode'])->toBe(0);
		expect($runner->run(['unknown-cmd'])['exitCode'])->toBe(2);
		expect($runner->run(['export', '--format=csv'])['exitCode'])->toBe(2);
	});

it('config schema validation boundaries', function () {
		$errors = ConfigSchema::validate([
			'wordpress_poll_interval'       => 5,
			'wordpress_vault_key_file'      => '/etc/../passwd',
			'wordpress_autoload_warn_bytes' => 2097152,
			'wordpress_autoload_crit_bytes' => 819200,
			'wordpress_min_concurrency'     => 16,
			'wordpress_max_concurrency'     => 4,
			'password'                      => 'leaked',
			'unknown_field'                 => 'x',
		]);

		expect($errors)->toHaveCount(6);
	});

it('integrations contracts and pages renderer escaping', function () {
		$db       = new MemoryDbAdapter();
		$repo     = new SiteRepository($db);
		$settings = new Settings();
		$vault    = new SecretVault($db, '');

		$repo->upsertSite([
			'slug'     => 'xss-site',
			'name'     => '<script>alert(1)</script>',
			'base_url' => 'https://xss.example.com',
			'username' => 'reader',
		]);
		$snap = SiteMetrics::fromObservation([
			'slug'                  => 'xss-site',
			'siteName'              => '<img src=x onerror=alert(1)>',
			'url'                   => 'https://xss.example.com',
			'wpVersion'             => '6.6.0',
			'ttfbMs'                => 210.0,
			'pluginsUpdatesPending' => 2,
			'themesUpdatesPending' => 0,
			'tlsExpiryDays'         => 50,
			'details'               => ['pluginDrift' => [['slug' => 'foo/foo.php', 'version' => '1.0', 'newVersion' => '1.1']]],
		], $settings);
		$repo->saveSnapshot($snap);

		$analysis = (new FleetAnalyzer($settings))->analyze([$snap]);
		$session  = [];
		$csrf     = CsrfGuard::hiddenField($session);

		$viewHtml = PagesRenderer::renderViewConsole($analysis, [$snap], FleetAnalyzer::tholdTemplates($settings));
		$opHtml   = PagesRenderer::renderOperatorConsole($csrf, $repo->listSites(), $analysis, $snap, ['OK'], ['Warn']);
		$admHtml  = PagesRenderer::renderAdminConsole($csrf, $repo->listSites(), ['xss-site' => false], $vault->healthStatus(), $settings, [], []);

		expect($admHtml)->not->toContain('<script>');
		expect($admHtml)->toContain('&lt;script&gt;');
		expect($viewHtml)->toContain('WordPress Fleet TTFB p95 Latency');
		expect($opHtml)->toContain('dry_run_probe');

		// Canonical Doctor list & run contracts.
		$listChecks = DoctorChecks::buildChecks(static fn (): SecretVault => $vault, static fn (): SiteRepository => $repo, static fn (): Settings => $settings, 'list');
		expect($listChecks)->toHaveCount(4);
		expect($listChecks[0]['id'])->toBe('wordpress.vault_keyfile');
		expect($listChecks[0]['status'])->toBe('info');

		$runChecks = DoctorChecks::buildChecks(static fn (): SecretVault => $vault, static fn (): SiteRepository => $repo, static fn (): Settings => $settings, 'run');
		expect($runChecks[0]['status'])->toBe('warn');

		$debug = DoctorChecks::buildDebugInfo(static fn (): SecretVault => $vault, static fn (): SiteRepository => $repo, static fn (): Settings => $settings);
		expect($debug[0]['id'])->toBe('wordpress.overview');
		expect($debug[0]['fields'])->toHaveKey('vault_keyfile');

		// Canonical Schema safety check: Cacti 1.2.31 interpolates table/column comments unescaped.
		foreach (Schema::tables() as $tableName => $def) {
			if (isset($def['comment']) && is_string($def['comment'])) {
				expect($def['comment'])->not->toContain("'");
			}

			foreach ((array) ($def['columns'] ?? []) as $col) {
				if (is_array($col) && isset($col['comment']) && is_string($col['comment'])) {
					expect($col['comment'])->not->toContain("'");
				}
			}
		}

		// Canonical MCP schema check: registerCategory precedes register, all objects are closed, all arrays are bounded.
		$abilities = [];
		$events    = [];
		$reg       = new class($abilities, $events) {
			/**
			 * @param array<string, mixed> $bag
			 * @param list<string> $events
			 */
			public function __construct(public array &$bag, public array &$events) {}
			public function registerCategory(string $id, string $label): void {
				$this->events[] = 'category:' . $id . ':' . $label;
			}
			/** @param array<string, mixed> $def */
			public function register(string $id, array $def): void {
				$this->events[] = 'ability:' . $id;
				$this->bag[$id] = $def;
			}
		};
		McpAbilities::register($reg, static fn (): SiteRepository => $repo, static fn (): Settings => $settings, static fn (int $u): bool => true);
		expect(array_keys($abilities))->toBe(['wordpress-list-sites', 'wordpress-get-health', 'wordpress-get-drift']);
		expect($events[0] ?? null)->toBe('category:monitoring:Monitoring');
		expect($events[1] ?? null)->toBe('ability:wordpress-list-sites');

		// Duplicate category LogicException must not abort ability registration.
		$dupBag = [];
		$dupReg = new class($dupBag) {
			/** @param array<string, mixed> $bag */
			public function __construct(public array &$bag) {}
			public function registerCategory(string $id, string $label): void {
				throw new \LogicException('Duplicate category');
			}
			/** @param array<string, mixed> $def */
			public function register(string $id, array $def): void {
				$this->bag[$id] = $def;
			}
		};
		McpAbilities::register($dupReg, static fn (): SiteRepository => $repo, static fn (): Settings => $settings, static fn (int $u): bool => true);
		expect($dupBag)->toHaveCount(3);

		foreach ($abilities as $id => $def) {
			wm_test_config_cli_ui_and_integrations_test_assertSchemaClosedAndBounded($def['input_schema'], $id . '.input_schema');
			wm_test_config_cli_ui_and_integrations_test_assertSchemaClosedAndBounded($def['output_schema'], $id . '.output_schema');
		}

		$healthOut = ($abilities['wordpress-get-health']['execute'])(1, new \stdClass());
		expect($healthOut['counts']['sites_total'])->toBe(1);
		$driftOut = ($abilities['wordpress-get-drift']['execute'])(1, new \stdClass());
		expect($driftOut['sites'])->toHaveCount(1);
		expect($driftOut['summary']['wpVersionCounts'])->toBe([['version' => '6.6.0', 'count' => 1]]);

		// Canonical API resource contract.
		$resources = ApiResources::build(static fn (): SiteRepository => $repo, static fn (): Settings => $settings);
		expect($resources[0]['collection'])->toBe('wordpressSites');
		expect($resources[0]['realm_read'])->toBe('wordpress_view.php');
		expect(($resources[0]['handlers']['get'])('xss-site'))->not->toBeNull();
		expect(($resources[0]['handlers']['get'])('missing'))->toBeNull();
		expect(($resources[1]['handlers']['get'])('fleet'))->toHaveKey('counts');
		expect(($resources[1]['handlers']['get'])('xss-site')['slug'])->toBe('xss-site');

		// Canonical CasC 1-arg registration.
		$cascBag = [];
		$cascReg = new class($cascBag) {
			/** @param list<array<string, mixed>> $bag */
			public function __construct(public array &$bag) {}
			/** @param array<string, mixed> $desc */
			public function register(array $desc): void {
				$this->bag[] = $desc;
			}
		};
		expect(CascProvider::register($cascReg, static fn (): Settings => $settings, static fn (Settings $s): bool => true, static fn (): SiteRepository => $repo))->toBeTrue();
		expect($cascBag)->toHaveCount(1);
		expect($cascBag[0]['slug'])->toBe('wordpress');
	});
