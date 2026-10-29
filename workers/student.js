// STUDENT worker: runs the attack code. It only ever sees the public challenge.
// Oracle questions go to the host worker through a MessagePort and wait synchronously
// on a SharedArrayBuffer, so the secret key never enters this runtime.
importScripts("common.js");

let py = null;
let weblab = null;
let sync = null;
let port = null;
const queue = [];

self.oracle_js = function (hex) {
  if (!sync || !port) return -1;
  Atomics.store(sync, 0, 0);
  port.postMessage({ hex });
  const res = Atomics.wait(sync, 0, 0, 30000);
  if (res === "timed-out") return -1;
  return Atomics.load(sync, 1);
};

async function handle(msg) {
  const { id, cmd, args = {} } = msg;
  try {
    switch (cmd) {
      case "port":
        port = msg.port;
        sync = new Int32Array(msg.sab);
        return reply(id, true);
      case "interrupt":
        if (py && msg.sab) py.setInterruptBuffer(new Uint8Array(msg.sab));
        return reply(id, true);
      case "run":
        return reply(id, weblab.run_attack(args.code, args.pub, !!args.oracle));
      case "baseline":
        return reply(id, weblab.run_baseline(args.method, args.pub, args.seconds));
      default:
        throw new Error("unknown command " + cmd);
    }
  } catch (err) {
    replyError(id, err);
  }
}

onmessage = (e) => {
  if (!weblab) return queue.push(e.data);
  handle(e.data);
};

bootPython("student")
  .then((r) => {
    py = r.py;
    weblab = r.weblab;
    postMessage({ type: "ready", role: "student" });
    while (queue.length) handle(queue.shift());
  })
  .catch((err) => postMessage({ type: "fatal", role: "student", error: String(err) }));
