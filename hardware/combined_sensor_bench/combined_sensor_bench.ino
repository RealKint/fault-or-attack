#include <Wire.h>
#include <Adafruit_SH110X.h>

Adafruit_SH1106G display(128, 64, &Wire, -1);
bool displayReady;

constexpr uint8_t sonarPin = 18;
constexpr uint8_t contactPin = 27;
constexpr uint8_t probePin = 34;
constexpr uint8_t lightPins[] = {32, 25, 33};  // Red, yellow, green.
// Bench thresholds based on 0 dry and 700+ with 1 cm submerged.
constexpr int wetThreshold = 400;
constexpr int dryThreshold = 200;
const char *probeState = "CHECK";

void setup() {
  Serial.begin(115200);
  pinMode(contactPin, INPUT_PULLUP);
  analogReadResolution(12);
  for (uint8_t pin : lightPins) {
    pinMode(pin, OUTPUT);
    digitalWrite(pin, LOW);
  }
  Wire.begin(21, 22);
  displayReady = display.begin(0x3c, true);
  if (displayReady) display.setTextColor(SH110X_WHITE);
}

void loop() {
  pinMode(sonarPin, OUTPUT);
  digitalWrite(sonarPin, LOW);
  delayMicroseconds(2);
  digitalWrite(sonarPin, HIGH);
  delayMicroseconds(10);
  digitalWrite(sonarPin, LOW);
  pinMode(sonarPin, INPUT);

  const unsigned long echoUs = pulseIn(sonarPin, HIGH, 25000);
  const float distanceCm = echoUs / 58.0f;
  char sonar[20];
  if (echoUs == 0) {
    snprintf(sonar, sizeof(sonar), "no echo");
  } else if (distanceCm < 4 || distanceCm > 400) {
    snprintf(sonar, sizeof(sonar), "outside range");
  } else {
    snprintf(sonar, sizeof(sonar), "%.1f cm", distanceCm);
  }
  const int probe = analogRead(probePin);
  if (probe >= wetThreshold) probeState = "WET";
  if (probe <= dryThreshold) probeState = "DRY";
  const char *contact = digitalRead(contactPin) == LOW ? "closed" : "open";
  Serial.printf("sonar=%s, probe=%d, contact=%s, probe_state=%s\n", sonar, probe, contact, probeState);
  if (displayReady) {
    display.clearDisplay();
    display.setCursor(0, 4);
    display.printf("Sonar: %s", sonar);
    display.setCursor(0, 26);
    display.printf("Probe: %d %s", probe, probeState);
    display.setCursor(0, 48);
    display.printf("Contact: %s", contact);
    display.display();
  }
  delay(500);
}
