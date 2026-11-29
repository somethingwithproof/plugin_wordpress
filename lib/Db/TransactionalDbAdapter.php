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

namespace Somethingwithproof\WordPress\Db;

/**
 * Optional transaction boundary extension for DbAdapter implementations that
 * support atomic multi-statement writes (such as remote site replication).
 */
interface TransactionalDbAdapter extends DbAdapter {
	/**
	 * Begin a database transaction.
	 *
	 * @return bool True when a transaction was started.
	 */
	public function beginTransaction(): bool;

	/**
	 * Commit the active database transaction.
	 *
	 * @return bool True when the commit succeeded.
	 */
	public function commit(): bool;

	/**
	 * Roll back the active database transaction.
	 *
	 * @return bool True when the rollback succeeded.
	 */
	public function rollBack(): bool;
}
