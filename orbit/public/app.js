import {isWithinPropagationWindow, toUtcIso} from '../lib/orbit-core.js';

const catalogueElement = document.querySelector('#catalogue');
const searchElement = document.querySelector('#search');
const canvas = document.querySelector('#globe');
const context = canvas.getContext('2d');
const statusElement = document.querySelector('#status');
const cesiumContainer = document.querySelector('#cesiumContainer');

let snapshot;
let selected;
let targetTime = new Date();
let timer;
let cesiumViewer;
let cesiumEntities = [];

const refreshKey = 'ava-orbit-last-refresh-attempt';
const refreshLimitMilliseconds = 2 * 60 * 60 * 1000;

const loadCatalogue = async () => {
	const response = await fetch('/api/catalogue');
	snapshot = await response.json();
	selected = snapshot.stations.find(station => station.noradId === '25544') ?? snapshot.stations[0];
	renderCatalogue();
	update();
};

const renderCatalogue = () => {
	const query = searchElement.value.trim().toLowerCase();
	const stations = snapshot.stations.filter(station =>
		station.name.toLowerCase().includes(query) || station.noradId.includes(query),
	);

	catalogueElement.replaceChildren();
	for (const station of stations) {
		const button = document.createElement('button');
		button.type = 'button';
		button.className = 'station';
		button.innerHTML = `<span>${escapeHtml(station.name)}</span><span>${station.noradId}</span>`;
		button.addEventListener('click', () => {
			selected = station;
			update();
		});
		catalogueElement.append(button);
	}
};

const escapeHtml = value => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

const propagate = station => {
	if (!station || !isWithinPropagationWindow(station.epoch, targetTime)) {
		return;
	}

	const satellite = globalThis.satellite;
	if (!satellite) {
		statusElement.textContent = 'satellite.js is unavailable.';
		return;
	}

	const satrec = satellite.twoline2satrec(station.tle[0], station.tle[1]);
	const positionAndVelocity = satellite.propagate(satrec, targetTime);
	if (!positionAndVelocity?.position || !positionAndVelocity.velocity) {
		return;
	}

	const gmst = satellite.gstime(targetTime);
	const geodetic = satellite.eciToGeodetic(positionAndVelocity.position, gmst);
	const latitude = satellite.degreesLat(geodetic.latitude);
	const longitude = satellite.degreesLong(geodetic.longitude);
	const altitudeKm = geodetic.height;
	const velocityKmS = Math.hypot(
		positionAndVelocity.velocity.x,
		positionAndVelocity.velocity.y,
		positionAndVelocity.velocity.z,
	);

	return {noradId: station.noradId, timestamp: targetTime.toISOString(), latitude, longitude, altitudeKm, velocityKmS};
};

const draw2d = () => {
	const width = canvas.width;
	const height = canvas.height;
	context.clearRect(0, 0, width, height);
	context.fillStyle = '#07111f';
	context.fillRect(0, 0, width, height);
	context.strokeStyle = '#24415e';
	context.lineWidth = 1;

	for (let longitude = -180; longitude <= 180; longitude += 30) {
		const x = (longitude + 180) / 360 * width;
		context.beginPath();
		context.moveTo(x, 0);
		context.lineTo(x, height);
		context.stroke();
	}

	for (let latitude = -90; latitude <= 90; latitude += 30) {
		const y = (90 - latitude) / 180 * height;
		context.beginPath();
		context.moveTo(0, y);
		context.lineTo(width, y);
		context.stroke();
	}

	const position = propagate(selected);
	if (position) {
		const x = (position.longitude + 180) / 360 * width;
		const y = (90 - position.latitude) / 180 * height;
		context.fillStyle = '#69b7ff';
		context.beginPath();
		context.arc(x, y, 7, 0, Math.PI * 2);
		context.fill();
		context.fillStyle = '#d9e7f7';
		context.fillText(selected.name, x + 10, y - 10);
		drawPath();
	}

	updateTelemetry(position);
};

const drawPath = () => {
	if (!selected) {
		return;
	}

	context.strokeStyle = '#f4b860';
	context.lineWidth = 2;
	context.beginPath();
	for (let index = -45; index <= 45; index++) {
		const time = new Date(targetTime.valueOf() + index * 2 * 60 * 1000);
		const previousTarget = targetTime;
		targetTime = time;
		const position = propagate(selected);
		targetTime = previousTarget;
		if (!position) {
			continue;
		}

		const x = (position.longitude + 180) / 360 * canvas.width;
		const y = (90 - position.latitude) / 180 * canvas.height;
		if (index === -45) {
			context.moveTo(x, y);
		} else {
			context.lineTo(x, y);
		}
	}

	context.stroke();
};

const updateTelemetry = position => {
	document.querySelector('#utc').textContent = toUtcIso(targetTime) ?? '—';
	document.querySelector('#lat').textContent = position ? `${position.latitude.toFixed(3)}°` : 'Stale / unavailable';
	document.querySelector('#lon').textContent = position ? `${position.longitude.toFixed(3)}°` : '—';
	document.querySelector('#alt').textContent = position ? `${position.altitudeKm.toFixed(1)} km` : '—';
	document.querySelector('#velocity').textContent = position ? `${position.velocityKmS.toFixed(3)} km/s` : '—';
	statusElement.textContent = position
		? `${selected.name} • epoch ${toUtcIso(selected.epoch) ?? 'unknown'}`
		: 'No propagation: element is invalid or more than seven days from its epoch.';
};

const update3d = () => {
	if (!globalThis.Cesium || !cesiumViewer) {
		statusElement.textContent = 'Cesium 1.146 could not initialize WebGL in this browser.';
		return;
	}

	const position = propagate(selected);
	for (const entity of cesiumEntities) {
		cesiumViewer.entities.remove(entity);
	}

	cesiumEntities = [];
	if (!position) {
		updateTelemetry(position);
		return;
	}

	const cartesian = Cesium.Cartesian3.fromDegrees(position.longitude, position.latitude, position.altitudeKm * 1000);
	cesiumEntities.push(cesiumViewer.entities.add({
		name: selected.name,
		position: cartesian,
		point: {pixelSize: 12, color: Cesium.Color.fromCssColorString('#69b7ff')},
		label: {text: selected.name, pixelOffset: new Cesium.Cartesian2(10, -10)},
	}));
	cesiumViewer.trackedEntity = cesiumEntities[0];
	updateTelemetry(position);
};

const update = () => {
	document.querySelector('#provenance').textContent =
		`${snapshot.source} • epoch ${toUtcIso(selected?.epoch) ?? 'unknown'} • retrieved ${toUtcIso(snapshot.retrievedAt)}`;
	if (cesiumContainer.hidden) {
		draw2d();
	} else {
		update3d();
	}
};

searchElement.addEventListener('input', renderCatalogue);
document.querySelector('#step-back').addEventListener('click', () => {targetTime = new Date(targetTime.valueOf() - 60 * 60 * 1000); update();});
document.querySelector('#step-forward').addEventListener('click', () => {targetTime = new Date(targetTime.valueOf() + 60 * 60 * 1000); update();});
document.querySelector('#now').addEventListener('click', () => {targetTime = new Date(); update();});
document.querySelector('#play').addEventListener('click', event => {
	if (timer) {
		clearInterval(timer);
		timer = undefined;
		event.currentTarget.textContent = 'Play';
		return;
	}

	event.currentTarget.textContent = 'Pause';
	timer = setInterval(() => {
		targetTime = new Date(targetTime.valueOf() + 60 * 1000);
		update();
	}, 500);
});

document.querySelector('#view2d').addEventListener('click', () => {
	cesiumContainer.hidden = true;
	canvas.hidden = false;
	document.querySelector('#view2d').classList.add('active');
	document.querySelector('#view3d').classList.remove('active');
	update();
});

document.querySelector('#view3d').addEventListener('click', () => {
	canvas.hidden = true;
	cesiumContainer.hidden = false;
	document.querySelector('#view3d').classList.add('active');
	document.querySelector('#view2d').classList.remove('active');
	if (!cesiumViewer && globalThis.Cesium) {
		try {
			cesiumViewer = new Cesium.Viewer(cesiumContainer, {
				animation: false,
				baseLayerPicker: false,
				timeline: false,
				navigationHelpButton: false,
			});
		} catch {
			statusElement.textContent = 'Cesium 1.146 could not initialize WebGL in this browser.';
		}
	}

	update();
});

document.querySelector('#refresh').addEventListener('click', async event => {
	const previousAttempt = Number(localStorage.getItem(refreshKey) ?? 0);
	const now = Date.now();
	if (previousAttempt && now - previousAttempt < refreshLimitMilliseconds) {
		const minutes = Math.ceil((refreshLimitMilliseconds - (now - previousAttempt)) / 60_000);
		event.currentTarget.textContent = `Retry in ${minutes} min`;
		return;
	}

	localStorage.setItem(refreshKey, String(now));
	event.currentTarget.disabled = true;
	try {
		const response = await fetch('/api/refresh', {method: 'POST'});
		const next = await response.json();
		if (!response.ok) {
			throw new Error(next.error ?? 'Refresh failed');
		}

		snapshot = next;
		selected = snapshot.stations.find(station => station.noradId === selected?.noradId) ?? snapshot.stations[0];
		renderCatalogue();
		update();
		statusElement.textContent = 'Catalogue refreshed successfully.';
	} catch (error) {
		statusElement.textContent = `Refresh failed; keeping the last usable snapshot. ${error.message}`;
	} finally {
		event.currentTarget.disabled = false;
		event.currentTarget.textContent = 'Refresh catalogue';
	}
});

document.querySelector('#export').addEventListener('click', () => {
	const positions = snapshot.stations.map(propagate).filter(Boolean);
	const url = new URL('/api/export.csv', location.origin);
	url.searchParams.set('positions', JSON.stringify(positions));
	location.href = url;
});

loadCatalogue();
