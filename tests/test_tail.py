"""Tests for FileFollower: rotation, truncation, glob, gzip-once, partial lines, resume."""

from __future__ import annotations

import gzip
import os
import tempfile
import unittest

from adf_sentinel.ingest.tail import FileFollower


class TestFileFollower(unittest.TestCase):
    def test_start_at_begin_and_end_and_partial_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "access.log")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("line1\nline2\n")

            f_end = FileFollower(p, start_at="end")
            self.assertEqual(f_end.poll(), [])
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("part")
            self.assertEqual(f_end.poll(), [])
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("ial3\n")
            self.assertEqual(f_end.poll(), ["partial3"])
            f_end.close()

            f_begin = FileFollower(p, start_at="begin")
            self.assertEqual(f_begin.poll(), ["line1", "line2", "partial3"])
            f_begin.close()

    def test_rename_rotation_drains_old_and_reads_new(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "access.log")
            p1 = os.path.join(td, "access.log.1")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("a1\n")

            fol = FileFollower(p, start_at="begin")
            self.assertEqual(fol.poll(), ["a1"])

            # Append final line to old file, rotate it away, create new file with fresh inode.
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("a2-before-rotate\n")
            os.rename(p, p1)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("b1-new-inode\n")

            got = fol.poll()
            self.assertEqual(got, ["a2-before-rotate", "b1-new-inode"])
            fol.close()

    def test_copytruncate_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "access.log")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("first-very-long-line-0123456789\nsecond-line\n")

            fol = FileFollower(p, start_at="begin")
            self.assertEqual(fol.poll(), ["first-very-long-line-0123456789", "second-line"])

            # Truncate in place (same inode) and write shorter content.
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("after-trunc\n")
            self.assertEqual(fol.poll(), ["after-trunc"])
            fol.close()

    def test_glob_and_gzip_read_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gz = os.path.join(td, "app.log.1.gz")
            with gzip.open(gz, "wt", encoding="utf-8") as fh:
                fh.write("gz1\ngz2\n")
            live = os.path.join(td, "app.log")
            with open(live, "w", encoding="utf-8") as fh:
                fh.write("live1\n")

            fol = FileFollower(os.path.join(td, "app.log*"), start_at="begin")
            got1 = fol.poll()
            self.assertEqual(got1, ["gz1", "gz2", "live1"])
            # Second poll must NOT re-read the .gz file.
            self.assertEqual(fol.poll(), [])
            fol.close()

    def test_oversize_line_dropped_and_checkpoint_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "access.log")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("ok1\n" + ("X" * 200) + "\nok2\n")

            fol = FileFollower(p, start_at="begin", max_line=64)
            self.assertEqual(fol.poll(), ["ok1", "ok2"])
            self.assertEqual(fol.oversize_dropped, 1)
            snap = fol.checkpoint()
            fol.close()

            with open(p, "a", encoding="utf-8") as fh:
                fh.write("ok3\n")
            fol2 = FileFollower(p, start_at="begin", max_line=64)
            fol2.restore(snap)
            self.assertEqual(fol2.poll(), ["ok3"])
            fol2.close()


if __name__ == "__main__":
    unittest.main()
