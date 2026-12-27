// The Worker with a ledger that hears late of the second request to take something.
import Entry, { Ledger as Inner, Space } from "../../../sei-relay-worker/index.js";

export { Space };

export default Entry;

export class Ledger extends Inner {
  asked = 0;

  async fetch(request) {
    if (request.url.endsWith("/take") && ++this.asked === 2) {
      await new Promise((heard) => setTimeout(heard, 3500));
    }
    return super.fetch(request);
  }
}
