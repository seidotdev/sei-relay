// What the platform calls. It looks at each message before it is copied into the memory of the
// Worker, which all objects on a computer may share.
import Entry, { Space as Inner } from "./build/index.js";

export { Ledger } from "./build/index.js";

export default Entry;

/** The most bytes that a frame has, like `MAX_FRAME` in `space.rs`. */
const MAX_FRAME = 64 << 10;

export class Space extends Inner {
  async webSocketMessage(socket, message) {
    if (message instanceof ArrayBuffer && message.byteLength <= MAX_FRAME) {
      return super.webSocketMessage(socket, message);
    }
    socket.close(1009, "");
    return super.webSocketClose(socket, 1009, "", true);
  }
}
