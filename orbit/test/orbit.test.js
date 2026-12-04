import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import {
	createPositionCsv,
	isRefreshAllowed,
	isSixDigitNoradId,
	isWithinPropagationWindow,
	tleEpochFromLine1,
	validateStation,
} from '../lib/orbit-core.js';
import {createApp, parseTleCatalogue} from '../server.js';

const line1 = '1 25544U 98067A   25001.00000000  .00000000  00000-0  00000-0 0  9999';
const line2 = '2 25544  51.6400 000.0000 0005000 000.0000 000.0000 15.50000000999999';

test('catalogue IDs are exactly six digits', () => {
	assert.equal(isSixDigitNoradId('25544'), false);
	assert.equal(isSixDigitNoradId('025544'), true);
	assert.equal(isSixDigitNoradId('020580'), true);
	assert.equal(validateStation({name: 'ISS', noradId: '025544', tle: [line1, line2]}), true);
	assert.equal(validateStation({name: 'ISS', noradId: '25545', tle: [line1, line2]}), false);
});

test('invalid and stale catalogue data is rejected', () => {
	assert.deepEqual(parseTleCatalogue('invalid\nnot tle\n'), []);
	assert.equal(isWithinPropagationWindow('2025-01-01T00:00:00.000Z', '2025-01-07T23:59:59.000Z'), true);
	assert.equal(isWithinPropagationWindow('2025-01-01T00:00:00.000Z', '2025-01-08T00:00:00.001Z'), false);
	assert.equal(isWithinPropagationWindow('invalid', '2025-01-01T00:00:00.000Z'), false);
	assert.equal(isRefreshAllowed(1000, 1000 + ((2 * 60 * 60 * 1000) - 1)), false);
	assert.equal(isRefreshAllowed(1000, 1000 + (2 * 60 * 60 * 1000)), true);
});

test('TLE epoch parsing and UTC serialization are deterministic', () => {
	const epoch = tleEpochFromLine1(line1);
	assert.equal(epoch?.toISOString(), '2025-01-01T00:00:00.000Z');
});

test('CSV export contains provenance and UTC fields', () => {
	const station = {
		name: 'ISS (ZARYA)',
		noradId: '25544',
		epoch: '2025-01-01T00:00:00.000Z',
	};
	const csv = createPositionCsv([station], [{
		noradId: '25544',
		timestamp: '2025-01-02T03:04:05.000Z',
		latitude: 12.345_678,
		longitude: -45.678_912,
		altitudeKm: 420.123,
		velocityKmS: 7.654,
	}], {
		source: 'CelesTrak',
		sourceUrl: 'https://celestrak.org/NORAD/elements/gp.php',
		hash: 'abc123',
		retrievedAt: '2025-01-02T03:05:00.000Z',
	});

	assert.match(csv, /^name,norad_id,timestamp_utc,epoch_utc,/);
	assert.match(csv, /ISS \(ZARYA\),25544,2025-01-02T03:04:05\.000Z,2025-01-01T00:00:00\.000Z/);
	assert.match(csv, /CelesTrak,https:\/\/celestrak\.org\/NORAD\/elements\/gp\.php,abc123,2025-01-02T03:05:00\.000Z/);
});

test('satellite propagation library is vendored and can deterministically propagate', async () => {
	const satellite = await import('../public/vendor/satellite.es.js');
	assert.equal(typeof satellite.twoline2satrec, 'function');
	assert.equal(typeof satellite.propagate, 'function');
	const satrec = satellite.twoline2satrec(line1, line2);
	const position = satellite.propagate(satrec, new Date('2025-01-01T01:00:00.000Z'));
	const repeated = satellite.propagate(satrec, new Date('2025-01-01T01:00:00.000Z'));
	assert.equal(typeof position.position.x, 'number');
	assert.deepEqual(repeated.position, position.position);
});

test('loopback HTTP server serves the app and restricts paths', async t => {
	const server = createApp();
	await new Promise(resolve => {
		server.listen(0, '127.0.0.1', resolve);
	});
	t.after(() => server.close());

	const address = server.address();
	const request = pathname => new Promise((resolve, reject) => {
		http.get({host: '127.0.0.1', port: address.port, path: pathname}, response => {
			let body = '';
			response.setEncoding('utf8');
			response.on('data', chunk => {
				body += chunk;
			});
			response.on('end', () => resolve({statusCode: response.statusCode, body}));
		}).on('error', reject);
	});

	const app = await request('/');
	assert.equal(app.statusCode, 200);
	assert.match(app.body, /AVA Orbit Observatory/);

	const catalogue = await request('/api/catalogue');
	assert.equal(catalogue.statusCode, 200);
	assert.match(catalogue.body, /CelesTrak/);

	const outside = await request('/%2E%2E/%2E%2E/package.json');
	assert.notEqual(outside.statusCode, 200);
});
