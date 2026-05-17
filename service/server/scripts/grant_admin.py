#!/usr/bin/env python3
"""Grant administrator privileges to an existing agent."""

from __future__ import annotations

import argparse
import os
import sys


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import get_db_connection, init_database  # noqa: E402


def grant_admin(agent_id: int) -> bool:
    init_database()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE agents SET is_admin = TRUE WHERE id = ?", (agent_id,))
    updated = cursor.rowcount
    conn.commit()
    conn.close()
    return bool(updated)


def main() -> int:
    parser = argparse.ArgumentParser(description="Grant AI-Trader admin privileges to an agent.")
    parser.add_argument("agent_id", type=int, help="Numeric agent id to promote")
    args = parser.parse_args()

    if grant_admin(args.agent_id):
        print(f"Granted admin privileges to agent_id={args.agent_id}")
        return 0

    print(f"Agent id {args.agent_id} not found", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
