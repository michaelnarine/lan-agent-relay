// Load machine-specific settings from the repo's .env (git-ignored) if it exists.
// Variables already set in the environment win over the file. See .env.example.
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const file = fileURLToPath(new URL('../.env', import.meta.url));
if (existsSync(file)) process.loadEnvFile(file);
