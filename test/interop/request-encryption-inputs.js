import { checkPlainBuilds } from './plain-echo.js';

export { buildEcho, options, soapVersions } from './plain-echo.js';

export const operation = open('./testdata/request-encryption/echo-success.xml');
export const expectedValue = 'REQUEST_PRIVATE_SENTINEL';

export default function () {
  checkPlainBuilds({success: operation}, expectedValue);
}
