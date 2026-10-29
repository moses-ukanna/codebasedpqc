// Shared start-up for both Python workers.
importScripts("../pyodide/pyodide.js");

async function bootPython(role) {
  const py = await loadPyodide({ indexURL: new URL("../pyodide/", self.location).href });
  py.setStdout({ batched: (text) => postMessage({ type: "out", role, text }) });
  py.setStderr({ batched: (text) => postMessage({ type: "err", role, text }) });
  for (const f of ["mceliece_lab.py", "weblab.py"]) {
    const res = await fetch(new URL("../py/" + f, self.location));
    if (!res.ok) throw new Error("could not load " + f);
    py.FS.writeFile("/home/pyodide/" + f, await res.text());
  }
  py.runPython("import sys\nif '/home/pyodide' not in sys.path: sys.path.insert(0, '/home/pyodide')\nimport weblab");
  return { py, weblab: py.pyimport("weblab") };
}

function reply(id, result) {
  postMessage({ type: "reply", id, result });
}

function replyError(id, err) {
  postMessage({ type: "reply", id, error: String(err && err.message ? err.message : err) });
}
