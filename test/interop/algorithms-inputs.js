import { checkPlainBuilds } from './plain-echo.js';

export { buildEcho, options } from './plain-echo.js';

export const operation = open('./testdata/algorithms/echo-success.xml');
const expectedValue = 'ALGORITHM_PRIVATE_SENTINEL';

export default function () {
  checkPlainBuilds({success: operation}, expectedValue);
}
