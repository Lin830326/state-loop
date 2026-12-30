/** FIFO concurrency semaphore that automatically cancels waiters when their HTTP response closes. */
export class Turns {
  #waiting = new Set();

  constructor(size) { Object.assign(this, { size, free: size }); }

  get busy() { return this.free < this.size; }

  /** Resolves true when a slot is acquired, or false if `response` closes while waiting. */
  async enter(response) {
    if (response.destroyed) return false;
    if (this.free > 0) {
      this.free -= 1;
      return true;
    }
    return new Promise((answer) => {
      const go = () => { response.off('close', quit); answer(true); };
      const quit = () => { this.#waiting.delete(go); answer(false); };
      this.#waiting.add(go);
      response.once('close', quit);
    });
  }

  leave() {
    const [next] = this.#waiting;
    this.#waiting.delete(next);
    if (next) next();
    else this.free += 1;
  }
}
