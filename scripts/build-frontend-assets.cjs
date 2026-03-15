const fs = require("fs");
const path = require("path");
const vm = require("vm");

const rootDir = path.resolve(__dirname, "..");
const wwwrootDir = path.join(rootDir, "wwwroot");

function writeFile(relativePath, contents) {
    const targetPath = path.join(rootDir, relativePath);
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, contents, "utf8");
}

function loadBabel() {
    const babelSource = fs.readFileSync(path.join(rootDir, "scripts", "vendor", "babel.standalone.min.js"), "utf8");
    const sandbox = { window: {}, self: {}, global: {} };
    sandbox.global = sandbox;
    sandbox.window = sandbox;
    sandbox.self = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(babelSource, sandbox);
    return sandbox.Babel;
}

function buildIndexAssets() {
    const indexJsx = fs.readFileSync(path.join(rootDir, "scripts", "src", "index.source.jsx"), "utf8");
    const babel = loadBabel();
    const transpiled = babel.transform(indexJsx, {
        presets: ["react"],
        comments: false,
        compact: false
    }).code;

    writeFile("wwwroot/js/index.app.js", transpiled + "\n");
}

buildIndexAssets();
