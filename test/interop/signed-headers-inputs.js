import { check } from 'k6';
import { matchesPlainBody, plainClients, soapVersions } from './plain-echo.js';

export { options } from './plain-echo.js';

const operation = open('./testdata/signed-headers/echo.xml');
const trace = open('./testdata/signed-headers/header-trace.xml');

export function buildEcho(client, {traceXML = trace, ...options} = {}) {
  return client.build('echo', operation, {
    headers: [{name: 'trace', xml: traceXML}],
    ...options,
  });
}

function matchesPlainHeader(request, expected) {
  // The plain SOAP serializer writes fixed Header and Body wrappers.
  const header = request.body.match(/<s:Header>([\s\S]*?)<\/s:Header><s:Body>/)?.[1];
  return header === expected;
}

export default function checkPlainBuilds() {
  for (const soapVersion of soapVersions) {
    const request = buildEcho(plainClients[soapVersion]);
    check(request, {
      ['SOAP ' + soapVersion + ' retains Body operation bytes']: r => matchesPlainBody(r, operation),
      ['SOAP ' + soapVersion + ' retains Header bytes']: r => matchesPlainHeader(r, trace),
    });
  }

  const changedTrace = trace.replace('xmlns:h="urn:trace"', "xmlns:h='urn:trace'");
  const request = buildEcho(plainClients['1.2'], {traceXML: changedTrace});
  check(request, {
    'SOAP 1.2 quote change keeps Trace text and length': () =>
      changedTrace.includes('>selected-original</h:Trace>') && changedTrace.length === trace.length,
    'SOAP 1.2 quote change keeps Body operation bytes': r => matchesPlainBody(r, operation),
    'SOAP 1.2 retains changed Trace bytes': r => matchesPlainHeader(r, changedTrace),
    'SOAP 1.2 changed Trace fails the original Header byte comparison': r => !matchesPlainHeader(r, trace),
  });
}
