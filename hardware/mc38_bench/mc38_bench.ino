constexpr uint8_t contactPin = 27;

void setup() {
  Serial.begin(115200);
  pinMode(contactPin, INPUT_PULLUP);
}

void loop() {
  if (digitalRead(contactPin) == LOW) {
    Serial.println("Contact closed");
  } else {
    Serial.println("Contact open");
  }
  delay(250);
}
