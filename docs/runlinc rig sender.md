# runlinc rig sender: send the rig's readings to the Fault or Attack console

This is the code to paste into the runlinc page so the tabletop rig sends one reading a second to the console.
It follows runlinc's own guide I15 ("Light sensor data Logging to Local CSV (runlinc + Python)"): runlinc's
code runs as JavaScript in the browser, reads the sensors in a one-second loop, and sends each reading with
`fetch()` as a JSON POST to a program on the laptop.

## 1. Start the console on the laptop

```bash
python "FAULT OR ATTACK.py" --admin --rig
```

It prints the address to send readings to, for example `http://192.168.1.24:8810/rig`. Like guide I15 says:
use the laptop's **192.168.x.x** address (not 127.0.0.1), and keep the laptop and the runlinc board on the
**same Wi-Fi**. Then open the console at http://127.0.0.1:8800.

No hardware yet? In a second terminal: `python "FAULT OR ATTACK.py" --fake-rig` sends simulated readings the
same way.

## 2. Name the ports on the left of the runlinc page

| Part | Name in runlinc | Type |
|---|---|---|
| Sonar:bit ultrasonic sensor | `Sonar` | **check your kit's guide** |
| Pump relay | `Pump` | digital output |
| Float switch (tank full) | `FloatHigh` | digital input |
| MC-38 reed switch (cabinet lid) | `Lid` | digital input |

## 3. HTML box

```html
<div>
  <h3>Rig to Fault or Attack</h3>
  <label>Console address:</label>
  <input id="serverUrl" type="text" value="http://192.168.1.24:8810/rig" size="34">
  <div id="Level">Level: N/A</div>
  <div id="Status">Status: idle</div>
</div>
```

Change `192.168.1.24` to the address the console printed.

## 4. JavaScript box

```javascript
// Tank calibration: measure these on YOUR tank with a ruler.
var EMPTY_CM = 20;   // sensor to the tank bottom
var FULL_CM  = 4;    // sensor to the "full" mark
var pumpOn = false;

function levelFromDistance(cm) {
  return 100 * (EMPTY_CM - cm) / (EMPTY_CM - FULL_CM);
}

async function sendReading(reading) {
  var url = document.getElementById('serverUrl').value.trim();
  var r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
                             body: JSON.stringify(reading) });
  return r.json();
}

function setStatus(text) {
  document.getElementById('Status').innerText = "Status: " + text;
}
```

## 5. Loop box

```javascript
// 1. Read the sensors.
var cm = readSonarCm();          // CHECK: replace with how your runlinc kit reads the Sonar:bit (see below)
var level = levelFromDistance(cm);
var full = digitalIn(FloatHigh); // CHECK: the runlinc name for reading a digital input
var lidOpen = digitalIn(Lid);    // CHECK: same as above

// 2. The rig's own controller: pump ON below 40 %, OFF above 60 % (the same as the simulator).
if (level < 40) { pumpOn = true; }
if (level > 60) { pumpOn = false; }
if (pumpOn) { turnOn(Pump); } else { turnOff(Pump); }   // CHECK: the runlinc names for switching an output

document.getElementById('Level').innerHTML = "Level: " + level.toFixed(1) + " %";

// 3. Send what the control room would see.
try {
  var reply = await sendReading({ level: level, pump_cmd: pumpOn, high_switch: full == 1, door: lidOpen == 1 });
  setStatus(reply.ok ? "sent, console second " + reply.second : "refused: " + reply.error);
} catch (e) {
  setStatus("Error: " + e);
}

// 4. Once a second, like guide I15.
await mSec(1000);
```

### What is checked and what is not

- **Checked in guide I15:** `analogIn(Name)` reads an analog port, `await mSec(1000)` waits one second, and
  `fetch(url, {method: "POST", ...})` with a JSON body reaches a Python program on the laptop (the program must
  send CORS headers; the console does).
- **Not checked (lines marked CHECK):** how runlinc reads the Sonar:bit ultrasonic sensor, reads a digital
  input and switches a digital output. Look these up in your kit's guides and replace the names. If runlinc
  cannot time the ultrasonic pulse, send `level` from whatever level sensor does work.
- **Optional fields** the console also accepts: `pump_feedback` (a current sensor on the pump wire),
  `outflow` (a flow meter), `sensor_b` (a second level sensor), `valve_cmd` (the servo valve, 0-100 %),
  `work_order` (planned work), `low_switch`. Each one you add switches on more of the detector's checks:
  `pump_feedback` and `outflow` are what the mass-balance and "pump running without a command" checks need.

## Safety

The control loop runs in the browser over Wi-Fi. If the page closes or the Wi-Fi drops, the loop stops and the
pump relay stays as it was. **The float switch must cut the pump's power directly in hardware**, not through
this code. The console only watches and advises; it never switches the pump.

## Security (part of the demo)

This link is plain HTTP over Wi-Fi with no login, exactly like the runlinc page itself. The console trusts only
the first device that sends (or the one named with `--rig-from`). A reading from any other device is ignored
and counted as a never-seen-before device writing to the plant, which is what someone spoofing the rig's
sensor over Wi-Fi looks like. Add `--rig-token SECRET` and a `token: "SECRET"` field in `sendReading` for a
shared secret.
