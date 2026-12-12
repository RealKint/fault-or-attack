# ESP32 sensor bench

The [combined sketch](combined_sensor_bench/combined_sensor_bench.ino) shows distance, water-probe state and contact position on a 128×64 SH1106 OLED. It also prints the readings over USB at 115200 baud. The detector and operator console do not yet consume this stream.

## Wiring

Unplug USB before moving wires. Set the expansion board's yellow jumper across **3V** and **V**, leaving **5V** exposed. On each numbered row, **S** is the GPIO signal, **V** is the selected supply and **G** is ground.

| Part | Connections |
| --- | --- |
| SH1106 OLED, address `0x3C` | On D21, connect VDD to V, GND to G and SDA to S. Connect SCK to D22 S. |
| Sonar:bit | On D18, match S, V and G to the same labels on the sensor. D18 handles both trigger and echo. |
| Water probe | On D34, match S, V and G. The sketch reads the analogue signal on S. |
| MC-38 magnetic contact | Put the switch leads in A10 and A12. Connect B10 to D27 S and B12 to G. The sketch enables the internal pull-up. |
| Traffic light | Connect the module's GND to D32 G. Wire the three colour pins through separate 10 kΩ resistors as shown below. |

| Colour | ESP32 to breadboard | Resistor | Breadboard to light |
| --- | --- | --- | --- |
| Red | D32 S to B15 | A15 to A20 | B20 to R |
| Yellow | D25 S to B1 | A1 to A5 | B5 to Y |
| Green | D33 S to B6 | A6 to A9 | B9 to G |

## Bench results, 10 December 2026

After reassembly, the OLED showed all three sensor readings. The sonar responded to a moving target, the contact changed state when the magnet moved, and the probe changed from wet to dry when lifted out of water. The sketch switches to WET at a raw reading of 400 or higher and to DRY at 200 or lower. Between those thresholds it keeps its previous state, or shows CHECK at startup.

All three lamps lit in sequence during the earlier two-second colour test. The current combined sketch holds D32, D25 and D33 low to keep the lamps off. It compiled, but USB disconnected before upload. The last verified firmware on the board still runs the colour test.

The relay clicked in an earlier D26 control test. Connect relay VCC to D26 V, IN to D26 S and GND to D26 G. Reconnection after the move and pump operation under load are pending. Keep pump and servo power disconnected for the sensor bench.

The [9 December serial capture](../data/bench/esp32-sensors-20261209T151400Z.csv) contains 12 stationary samples. Each recorded 23.7 cm, a raw probe reading of 0 and an open contact.

## Running the sketches

In Arduino IDE, select **ESP32 Dev Module**. The bench used the Espressif ESP32 board package 3.3.11, Adafruit SH110X 2.1.15, Adafruit GFX Library 1.12.6 and Adafruit BusIO 1.17.4. Open the combined sketch and choose **Verify** to compile it. Choose the board's USB port and **Upload** to replace the firmware, then open Serial Monitor at **115200 baud**.

For single-sensor checks, use the [sonar sketch](sonar_bench/sonar_bench.ino) or the [contact sketch](mc38_bench/mc38_bench.ino).
