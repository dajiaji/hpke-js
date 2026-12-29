// Oblivious HTTP (RFC 9458) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
// AES-128-GCM, and the chunked encoding: a client gets a JSON resource of a
// target through a relay and a gateway.
//
// The sample has no network: the gateway is called in the place of the relay,
// in memory, and answers as the target. In an application, the client is
// given the URL of a relay which is deployed, and the gateway forwards the
// request to the target.
import { Aes128Gcm, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import {
  createChunkedEncoding,
  createOhttpClient,
  createOhttpGateway,
  createOhttpGatewayHandler,
  type KdfAeadPair,
  type OhttpClient,
  type OhttpEncoding,
  ohttpFetch,
  type OhttpGateway,
} from "@hpke/ohttp";

/** What the target answers in this sample. */
interface Greeting {
  message: string;
  method: string;
  path: string;
}

type FetchHandler = (request: Request) => Promise<Response>;

/** Gets a JSON resource through Oblivious HTTP. */
async function fetchJson<T>(
  client: OhttpClient,
  url: string | URL,
  init?: RequestInit,
): Promise<T> {
  const response = await ohttpFetch(client, url, init);
  if (!response.ok) {
    throw new Error(`The target answered HTTP ${response.status}`);
  }
  return await response.json() as T;
}

const kem = new DhkemX25519HkdfSha256();
const suite: KdfAeadPair = { kdf: new HkdfSha256(), aead: new Aes128Gcm() };
const encoding: OhttpEncoding = createChunkedEncoding();

// The gateway generates a key pair, and publishes its key configuration.
const gateway: OhttpGateway = createOhttpGateway({
  keyId: 1,
  kem,
  ...(await kem.generateKeyPair()),
  kdfAeadPairs: [suite],
  encoding,
});

// The client takes the key configuration of the gateway, and the URL of the
// relay.
const client: OhttpClient = createOhttpClient({
  kem,
  ...suite,
  encoding,
  keyConfig: await gateway.publicKeyConfig,
  relayUrl: "https://relay.example/ohttp",
});

// The gateway decrypts a request, forwards it, and encrypts the response.
// Here it answers as the target, with what it got.
const handle: FetchHandler = createOhttpGatewayHandler({
  gateway,
  forward(request: Request): Promise<Response> {
    const greeting: Greeting = {
      message: "Hello world!",
      method: request.method,
      path: new URL(request.url).pathname,
    };
    return Promise.resolve(Response.json(greeting));
  },
});

// The relay of this sample: what the client sends to the relay is given to
// the gateway.
const realFetch = globalThis.fetch;
globalThis.fetch = (input, init) => handle(new Request(input, init));
let greeting: Greeting;
try {
  greeting = await fetchJson<Greeting>(client, "https://origin.example/hello");
} finally {
  globalThis.fetch = realFetch;
}

// The target got the request of the client, and the client its answer.
if (
  greeting.method !== "GET" || greeting.path !== "/hello" ||
  greeting.message !== "Hello world!"
) {
  throw new Error("The answer of the target differs.");
}
console.log(
  `Oblivious HTTP: ${greeting.method} ${greeting.path} through the relay ` +
    `and the gateway, and "${greeting.message}".`,
);
