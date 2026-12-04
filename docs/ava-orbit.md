# AVA Orbit Observatory

AVA Orbit is a loopback-only observatory for public CelesTrak station elements.

Start it with:

```sh
npm run orbit:start
```

Then open <http://127.0.0.1:4173>.

On Windows, run `scripts\START_AVA_ORBIT.cmd`. It does not require administrator
rights or an API key.

The bundled catalogue is explicitly dated to 2025-01-01 UTC. Refreshes are
manual and limited to one attempt per two hours per browser. Failed or invalid
refreshes preserve the last usable snapshot.

Positions are not propagated when the requested time is more than seven days
from the element epoch. CSV exports include the satellite name and NORAD ID,
UTC position time and epoch, numeric telemetry, CelesTrak source and URL,
snapshot hash, and retrieval time.

CesiumJS 1.146 is loaded from the official Cesium CDN. `satellite.js` 6.0.1 is
vendored in `orbit/public/vendor` with its MIT license.
