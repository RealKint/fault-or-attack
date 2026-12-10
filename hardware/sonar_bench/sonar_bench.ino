// ELECFREAKS Sonar:bit uses the same signal wire for the trigger and echo.
constexpr uint8_t sonarPin = 18;
constexpr unsigned long echoTimeoutUs = 25000;

void setup() {
  Serial.begin(115200);
  pinMode(sonarPin, INPUT);
}

void loop() {
  pinMode(sonarPin, OUTPUT);
  digitalWrite(sonarPin, LOW);
  delayMicroseconds(2);
  digitalWrite(sonarPin, HIGH);
  delayMicroseconds(10);
  digitalWrite(sonarPin, LOW);
  pinMode(sonarPin, INPUT);

  const unsigned long echoUs = pulseIn(sonarPin, HIGH, echoTimeoutUs);
  const float distanceCm = echoUs / 58.0f;
  if (echoUs == 0) {
    Serial.println("No echo");
  } else if (distanceCm < 4.0f || distanceCm > 400.0f) {
    Serial.println("Outside sensor range");
  } else {
    Serial.print(distanceCm, 1);
    Serial.println(" cm");
  }
  delay(500);
}
