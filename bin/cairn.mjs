#!/usr/bin/env -S node --disable-sigusr1
import { main } from '../dist/cli.js';

process.exitCode = await main(process.argv.slice(2));
