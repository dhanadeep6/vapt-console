'use strict';
const path = require('node:path');
const fs = require('node:fs');

const root = path.resolve(__dirname, '..', '..');
const data = path.resolve(process.env.VC_DATA_DIR || path.join(root, 'data'));
const p = {
  root,
  app: path.join(root, 'app'),
  web: path.join(root, 'app', 'web'),
  config: path.join(root, 'app', 'config'),
  data,
  feeds: path.join(data, 'feeds'),
  downloads: path.join(data, 'feeds', 'downloads'),
  logs: path.join(data, 'logs'),
  appDb: path.join(data, 'app.sqlite'),
  settings: path.join(data, 'settings.json'),
  knownHosts: path.join(data, 'ssh_known_hosts'),
};
for (const d of [p.data, p.feeds, p.downloads, p.logs]) fs.mkdirSync(d, { recursive: true });
module.exports = p;
