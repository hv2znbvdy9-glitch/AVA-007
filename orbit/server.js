import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import process from 'node:process';
import {fileURLToPath} from 'node:url';

import {
	createPositionCsv, isSixDigitNoradId, tleEpochFromLine1, validateStation,
} from './lib/orbit-core.js';

const dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDirectory = path.join(dirname, 'public');
const dataDirectory = path.join(dirname, 'data');
const host = '127.0.0.1';
const port = Number(process.env.ORBIT_PORT ?? 4173);

const mimeTypes = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'text/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.json': 'application/json; charset=utf-8',
	'.svg': 'image/svg+xml',
};

const sourceUrl = 'https://celestrak.org/NORAD/elements/gp.php?GROUP=stations&FORMAT=tle';

export const hashSnapshot = snapshot => crypto.createHash('sha256').update(JSON.stringify(snapshot)).digest('hex');

export const parseTleCatalogue = text => {
	const lines = text.replaceAll('\r\n', '\n').split('\n');
	const stations = [];

	for (let index = 0; index < lines.length - 2;) {
		const name = lines[index]?.trim();
		const line1 = lines[index + 1]?.trim();
		const line2 = lines[index + 2]?.trim();
		if (!name || !line1.startsWith('1 ') || !line2.startsWith('2 ')) {
			index++;
			continue;
		}

		const noradId = line1.slice(2, 7).trim().padStart(6, '0');
		const station = {
			name,
			noradId,
			epoch: tleEpochFromLine1(line1)?.toISOString(),
			tle: [line1, line2],
		};
		if (isSixDigitNoradId(noradId) && validateStation(station)) {
			stations.push(station);
		}

		index += 3;
	}

	return stations;
};

export const createApp = () => {
	let catalogue = JSON.parse(fs.readFileSync(path.join(dataDirectory, 'stations.json'), 'utf8'));
	let snapshot = {
		...catalogue,
		source: 'CelesTrak',
		sourceUrl,
		retrievedAt: catalogue.retrievedAt,
	};
	snapshot.hash = hashSnapshot(snapshot);

	const updateSnapshot = async () => {
		const response = await fetch(sourceUrl, {headers: {accept: 'text/plain'}});
		if (!response.ok) {
			throw new Error(`CelesTrak refresh failed with HTTP ${response.status}`);
		}

		const stations = parseTleCatalogue(await response.text());
		if (stations.length === 0) {
			throw new Error('CelesTrak refresh returned invalid data');
		}

		const next = {
			stations,
			source: 'CelesTrak',
			sourceUrl,
			retrievedAt: new Date().toISOString(),
		};
		const nextHash = hashSnapshot(next);
		catalogue = {...next, hash: nextHash};
		snapshot = catalogue;
		return snapshot;
	};

	return http.createServer(async (request, response) => {
		const url = new URL(request.url ?? '/', `http://${host}:${port}`);
		const pathname = (() => {
			try {
				return decodeURIComponent(url.pathname);
			} catch {
				return url.pathname;
			}
		})();

		if (pathname.startsWith('//') || pathname.includes('/../')) {
			response.writeHead(403);
			response.end();
			return;
		}

		if (pathname === '/api/catalogue') {
			sendJson(response, snapshot);
			return;
		}

		if (pathname === '/api/refresh' && request.method === 'POST') {
			try {
				sendJson(response, await updateSnapshot());
			} catch (error) {
				sendJson(response, {error: error instanceof Error ? error.message : 'Refresh failed', snapshot}, 502);
			}

			return;
		}

		if (pathname === '/api/export.csv') {
			const positions = JSON.parse(url.searchParams.get('positions') ?? '[]');
			const csv = createPositionCsv(snapshot.stations, positions, snapshot);
			response.writeHead(200, {
				'content-type': 'text/csv; charset=utf-8',
				'content-disposition': 'attachment; filename="ava-orbit.csv"',
			});
			response.end(csv);
			return;
		}

		if (pathname === '/api/health') {
			sendJson(response, {ok: true, loopback: host});
			return;
		}

		if (request.method !== 'GET') {
			response.writeHead(405);
			response.end();
			return;
		}

		const relative = pathname === '/' ? 'index.html' : pathname.slice(1);
		const filePath = path.resolve(publicDirectory, relative);
		if (!filePath.startsWith(`${publicDirectory}${path.sep}`) && filePath !== path.join(publicDirectory, 'index.html')) {
			response.writeHead(403);
			response.end();
			return;
		}

		try {
			const content = await fsPromises.readFile(filePath);
			response.writeHead(200, {'content-type': mimeTypes[path.extname(filePath)] ?? 'application/octet-stream'});
			response.end(content);
		} catch {
			response.writeHead(404);
			response.end();
		}
	});
};

const sendJson = (response, value, statusCode = 200) => {
	response.writeHead(statusCode, {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'});
	response.end(JSON.stringify(value));
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	const server = createApp();
	server.listen(port, host, () => {
		console.log(`AVA Orbit listening on http://${host}:${port}`);
	});
}
