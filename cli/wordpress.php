#!/usr/bin/env php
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

if (PHP_SAPI !== 'cli') {
	exit(1);
}

$origCwd = getcwd();
$dir     = __DIR__;
chdir($dir . '/../../..');

require('./include/cli_check.php');
require_once($config['base_path'] . '/plugins/wordpress/setup.php');

if (wordpress_refuse_unsupported_php()) {
	exit(1);
}

wordpress_boot();

$args = array_slice($argv, 1);

if (is_string($origCwd) && $origCwd !== '') {
	$argCount = count($args);

	for ($i = 0; $i < $argCount; $i++) {
		if (strpos($args[$i], '--file=') === 0) {
			$path = substr($args[$i], 7);

			if ($path !== '' && $path[0] !== '/') {
				$args[$i] = '--file=' . $origCwd . '/' . $path;
			}
		} elseif ($args[$i] === '--file' && ($i + 1) < $argCount) {
			$path = $args[$i + 1];

			if ($path !== '' && $path[0] !== '/' && strpos($path, '--') !== 0) {
				$args[$i + 1] = $origCwd . '/' . $path;
				$i++;
			}
		}
	}
}
$runner = new \Somethingwithproof\WordPress\Cli\CliRunner(
	static function (): \Somethingwithproof\WordPress\Settings {
		return wordpress_settings();
	},
	static function (\Somethingwithproof\WordPress\Settings $settings): bool {
		return wordpress_save_settings($settings);
	},
	wordpress_repository(),
	wordpress_poller()
);
$result = $runner->run($args);

if ($result['stdout'] !== '') {
	fwrite(STDOUT, $result['stdout']);
}

if ($result['stderr'] !== '') {
	fwrite(STDERR, $result['stderr']);
}

exit($result['exitCode']);
