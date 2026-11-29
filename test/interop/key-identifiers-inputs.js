import { checkPlainBuilds } from './plain-echo.js';

export { buildEcho, options } from './plain-echo.js';

export const operation = open('./testdata/key-identifiers/echo-success.xml');
const expectedValue = 'KEY_IDENTIFIER_PRIVATE_SENTINEL';

export default function () {
  checkPlainBuilds({success: operation}, expectedValue);
}
