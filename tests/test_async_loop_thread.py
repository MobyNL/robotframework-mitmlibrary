import asyncio
from unittest import TestCase

from MitmLibrary.async_loop_thread import AsyncLoopThread


class TestAsyncLoopThread(TestCase):
    def setUp(self):
        self.thread = AsyncLoopThread()

    def tearDown(self):
        if self.thread.is_alive():
            self.thread.loop.call_soon_threadsafe(self.thread.loop.stop)
            self.thread.join(timeout=5)
        if not self.thread.loop.is_closed():
            self.thread.loop.close()

    def test_init(self):
        """The thread owns its own event loop and is a daemon."""
        self.assertIsInstance(self.thread.loop, asyncio.AbstractEventLoop)
        self.assertTrue(self.thread.daemon)
        self.assertFalse(self.thread.loop.is_running())

    def test_run_event_loop(self):
        """Starting the thread runs the loop, and coroutines can be scheduled on it."""

        async def answer():
            return 42

        self.thread.start()
        future = asyncio.run_coroutine_threadsafe(answer(), self.thread.loop)
        self.assertEqual(future.result(timeout=5), 42)
        self.assertTrue(self.thread.loop.is_running())

    def test_stopping_the_loop_ends_the_thread(self):
        """Stopping the loop lets the thread terminate."""
        self.thread.start()
        # Wait for the loop to actually be running before stopping it.
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0), self.thread.loop).result(
            timeout=5
        )
        self.thread.loop.call_soon_threadsafe(self.thread.loop.stop)
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())

    def test_stop_ends_the_thread_and_closes_the_loop(self):
        self.thread.start()
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0), self.thread.loop).result(
            timeout=5
        )
        self.thread.stop()
        self.assertFalse(self.thread.is_alive())
        self.assertTrue(self.thread.loop.is_closed())

    def test_stop_cancels_tasks_that_are_still_pending(self):
        """A proxy that failed to bind leaves mitmproxy's tasks behind. Closing the loop
        under them made them fail later, on garbage collection, on the console."""
        cancelled = []

        async def forever():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

        self.thread.start()
        future = asyncio.run_coroutine_threadsafe(forever(), self.thread.loop)
        self.thread.stop()
        self.assertEqual(cancelled, [True])
        self.assertTrue(future.cancelled())
        self.assertTrue(self.thread.loop.is_closed())

    def test_stop_is_idempotent(self):
        """The library stops the thread on shutdown, which a suite may trigger twice."""
        self.thread.start()
        self.thread.stop()
        self.thread.stop()  # must not raise on an already closed loop
        self.assertTrue(self.thread.loop.is_closed())

    def test_stop_on_a_thread_that_never_started(self):
        """Constructing the library creates the loop; stopping before use must work."""
        self.thread.stop()
        self.assertTrue(self.thread.loop.is_closed())
