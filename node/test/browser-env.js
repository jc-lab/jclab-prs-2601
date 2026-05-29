const TestEnvironment = require('jest-environment-jsdom').TestEnvironment;
const { TextDecoder, TextEncoder } = require('util');

class CustomTestEnvironment extends TestEnvironment {
  setup() {
    return super.setup()
      .then(() => {
        this.global.Buffer = Buffer;
        this.global.Uint8Array = Uint8Array;
        this.global.TextEncoder = TextEncoder;
        this.global.TextDecoder = TextDecoder;
      });
  }
}

module.exports = CustomTestEnvironment;
