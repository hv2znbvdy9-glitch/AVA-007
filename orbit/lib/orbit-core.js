export const PROPAGATION_WINDOW_DAYS = 7;
export const REFRESH_LIMIT_MILLISECONDS = 2 * 60 * 60 * 1000;

export const isSixDigitNoradId = value => /^\d{6}$/.test(String(value));

export const parseUtc = value => {
	const date = new Date(value);
	return Number.isFinite(date.valueOf()) ? date : undefined;
};

export const toUtcIso = value => parseUtc(value)?.toISOString();

export const tleEpochFromLine1 = line1 => {
	if (typeof line1 !== 'string' || line1.length < 32) {
		return;
	}

	const yearNumber = Number(line1.slice(18, 20));
	const dayOfYear = Number(line1.slice(20, 23));
	const fractionalDay = Number(`0.${line1.slice(24, 33).replaceAll(/\D/g, '')}`);
	if (!Number.isFinite(yearNumber) || !Number.isFinite(dayOfYear) || !Number.isFinite(fractionalDay)) {
		return;
	}

	const year = yearNumber >= 57 ? 1900 + yearNumber : 2000 + yearNumber;
	const epoch = new Date(Date.UTC(year, 0, 1));
	epoch.setUTCDate(epoch.getUTCDate() + dayOfYear - 1);
	epoch.setUTCMilliseconds(fractionalDay * 24 * 60 * 60 * 1000);
	return epoch;
};

export const validateStation = station => {
	if (!station || typeof station !== 'object') {
		return false;
	}

	const id = String(station.noradId ?? '');
	if (!isSixDigitNoradId(id)) {
		return false;
	}

	if (typeof station.name !== 'string' || station.name.trim() === '') {
		return false;
	}

	const [line1, line2] = station.tle ?? [];
	if (typeof line1 !== 'string' || typeof line2 !== 'string') {
		return false;
	}

	if (!line1.startsWith('1 ') || !line2.startsWith('2 ')) {
		return false;
	}

	const parsedId = line1.slice(2, 7).trim();
	const line2Id = line2.slice(2, 7).trim();
	return Number(parsedId) === Number(id) && Number(line2Id) === Number(id);
};

export const isWithinPropagationWindow = (epoch, target) => {
	const epochDate = parseUtc(epoch);
	const targetDate = parseUtc(target);
	if (!epochDate || !targetDate) {
		return false;
	}

	const difference = Math.abs(targetDate.valueOf() - epochDate.valueOf()) / 86_400_000;
	return difference <= PROPAGATION_WINDOW_DAYS;
};

export const isRefreshAllowed = (lastAttempt, now = Date.now(), limit = REFRESH_LIMIT_MILLISECONDS) => {
	const previous = Number(lastAttempt);
	const current = Number(now);
	return !Number.isFinite(previous) || previous === 0 || !Number.isFinite(current)
		|| current - previous >= limit;
};

export const csvEscape = value => {
	const string = String(value ?? '');
	return /[",\r\n]/.test(string) ? `"${string.replaceAll('"', '""')}"` : string;
};

export const createPositionCsv = (stations, positions, snapshot) => {
	const rows = [
		['name', 'norad_id', 'timestamp_utc', 'epoch_utc', 'latitude_deg', 'longitude_deg', 'altitude_km', 'velocity_km_s', 'source', 'source_url', 'snapshot_hash', 'retrieved_utc'],
	];

	for (const station of stations) {
		const position = positions.find(item => item.noradId === station.noradId);
		if (!position) {
			continue;
		}

		rows.push([
			station.name,
			station.noradId,
			toUtcIso(position.timestamp),
			toUtcIso(station.epoch),
			position.latitude.toFixed(6),
			position.longitude.toFixed(6),
			position.altitudeKm.toFixed(3),
			position.velocityKmS.toFixed(3),
			snapshot.source,
			snapshot.sourceUrl,
			snapshot.hash,
			toUtcIso(snapshot.retrievedAt),
		]);
	}

	return `${rows.map(row => row.map(value => csvEscape(value)).join(',')).join('\r\n')}\r\n`;
};
