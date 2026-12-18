'use strict';
// Extracts each object inside the top-level "vulnerabilities" array of an NVD 2.0 feed
// without loading the whole (multi-hundred-MB) document into memory.
const { StringDecoder } = require('node:string_decoder');

class ArrayItemExtractor {
  constructor(onItem) {
    this.onItem = onItem;
    this.decoder = new StringDecoder('utf8');
    this.stack = [];       // container types: '{' or '['
    this.inString = false;
    this.escape = false;
    this.capture = null;   // array of string pieces for the current item
    this.captureStart = 0;
    this.count = 0;
  }
  write(buf) { this._process(this.decoder.write(buf)); }
  end() {
    this._process(this.decoder.end());
    if (this.stack.length || this.capture) throw new Error('Truncated JSON document');
  }
  _process(text) {
    let start = this.capture ? 0 : -1;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (this.inString) {
        if (this.escape) this.escape = false;
        else if (c === '\\') this.escape = true;
        else if (c === '"') this.inString = false;
        continue;
      }
      if (c === '"') { this.inString = true; continue; }
      if (c === '{' || c === '[') {
        // item objects live at: { (root) -> [ (vulnerabilities) -> { (item)
        if (c === '{' && this.stack.length === 2 && this.stack[0] === '{' && this.stack[1] === '[') {
          this.capture = [];
          start = i;
        }
        this.stack.push(c);
      } else if (c === '}' || c === ']') {
        const open = this.stack.pop();
        if ((c === '}' && open !== '{') || (c === ']' && open !== '[')) throw new Error('Malformed JSON structure');
        if (c === '}' && this.capture && this.stack.length === 2) {
          this.capture.push(text.slice(start, i + 1));
          const json = this.capture.join('');
          this.capture = null;
          start = -1;
          this.count++;
          this.onItem(JSON.parse(json));
        }
      }
    }
    if (this.capture && start >= 0) this.capture.push(text.slice(start));
  }
}

module.exports = { ArrayItemExtractor };
