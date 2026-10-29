// HOST worker: creates challenges, keeps the secret key, answers the oracle, checks answers.
// The student's code never runs here.
importScripts("common.js");

let weblab = null;
let sync = null; // Int32Array on a SharedArrayBuffer: [state, value]
let port = null;
const queue = [];

function answerOracle(e) {
  let r = -1;
  try {
    r = weblab.oracle(e.data.hex);
  } catch (err) {
    r = -1;
  }
  Atomics.store(sync, 1, r);
  Atomics.store(sync, 0, 1);
  Atomics.notify(sync, 0);
}

async function handle(msg) {
  const { id, cmd, args = {} } = msg;
  try {
    switch (cmd) {
      case "port":
        port = msg.port;
        sync = new Int32Array(msg.sab);
        port.onmessage = answerOracle;
        return reply(id, true);
      case "new":
        return reply(id, weblab.new_challenge(args.level, args.scenario, args.seed ?? null));
      case "forget":
        weblab.forget_secret();
        return reply(id, true);
      case "resetOracle":
        weblab.reset_oracle(args.limit ?? null);
        return reply(id, true);
      case "check":
        return reply(id, weblab.check(args.pub, args.message ?? null));
      case "answerFile":
        return reply(id, weblab.answer_file() ?? null);
      case "reveal":
        return reply(id, weblab.reveal(args.pub) ?? null);
      case "cli":
        weblab.run_cli(JSON.stringify(args.argv));
        return reply(id, true);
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

bootPython("host")
  .then((r) => {
    weblab = r.weblab;
    postMessage({ type: "ready", role: "host", info: weblab.info() });
    while (queue.length) handle(queue.shift());
  })
  .catch((err) => postMessage({ type: "fatal", role: "host", error: String(err) }));
