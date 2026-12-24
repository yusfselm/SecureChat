/**
 * Owner: A
 * Opens SQLite and applies the server-owned schema.
 */
import Database from "better-sqlite3";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { config } from "../config.ts";

let database: Database.Database | undefined;
let openedDatabasePath: string | undefined;

export function openDatabase(databasePath = config.databasePath): Database.Database {
  if (database) {
    if (openedDatabasePath === databasePath) {
      return database;
    }
    database.close();
    database = undefined;
    openedDatabasePath = undefined;
  }

  mkdirSync(dirname(databasePath), { recursive: true });

  const nextDatabase = new Database(databasePath);
  nextDatabase.pragma("foreign_keys = ON");
  nextDatabase.pragma("busy_timeout = 5000");

  const schemaUrl = new URL("./schema.sql", import.meta.url);
  const schemaPath = fileURLToPath(schemaUrl);
  nextDatabase.exec(readFileSync(schemaPath, "utf8"));

  database = nextDatabase;
  openedDatabasePath = databasePath;
  return nextDatabase;
}

export function getDatabase(): Database.Database {
  return database ?? openDatabase();
}

export function closeDatabase(): void {
  database?.close();
  database = undefined;
}
