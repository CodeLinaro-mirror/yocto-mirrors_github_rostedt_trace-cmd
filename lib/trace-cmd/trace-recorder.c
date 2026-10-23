// SPDX-License-Identifier: LGPL-2.1
/*
 * Copyright (C) 2009, 2010 Red Hat Inc, Steven Rostedt <srostedt@redhat.com>
 *
 */
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <time.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

#include "tracefs.h"
#include "trace-cmd-private.h"
#include "trace-cmd-local.h"
#include "event-utils.h"

/* F_GETPIPE_SZ was introduced in 2.6.35, older systems don't have it */
#ifndef F_GETPIPE_SZ
# define F_GETPIPE_SZ	1032 /* The Linux number for the option */
#endif

#ifndef SPLICE_F_MOVE
# define SPLICE_F_MOVE		1
# define SPLICE_F_NONBLOCK	2
# define SPLICE_F_MORE		4
# define SPLICE_F_GIFT		8
#endif

#define POLL_TIMEOUT_MS		1000

struct tracecmd_recorder {
	struct tracefs_cpu *tcpu;
	int		fd;
	int		fd1;
	int		fd2;
	int		page_size;
	int		subbuf_size;
	int		cpu;
	int		stop;
	int		max;
	int		pages;
	int		count;
	unsigned	flags;
	char		*buf;
	struct tracecmd_compression *compress;
	struct tep_handle *compress_tep;
	size_t		compress_block_size;
	size_t		compress_pending;
	unsigned long long	raw_size;
	char		*raw_size_file;
	char		*error_file;
	bool		stream_compression;
	bool		stream_failed;
};

#define TRACE_RECORD_COMPRESS_PAGES	10

static int append_file(int size, int dst, int src)
{
	char buf[size];
	int r;

	lseek(src, 0, SEEK_SET);

	/* If there's an error, then we are pretty much screwed :-p */
	do {
		r = read(src, buf, size);
		if (r < 0)
			return r;
		r = write(dst, buf, r);
		if (r < 0)
			return r;
	} while (r);
	return 0;
}

/*
 * Create the empty TRACE_CMD_REC_ERROR_SUFFIX marker, which tells the writer
 * that this CPU file is not usable.  It is put in place before the stream is
 * started and removed once it is complete, see the description of the marker
 * files in trace-cmd-private.h.
 */
static int mark_stream_error(struct tracecmd_recorder *recorder)
{
	int fd;

	fd = open(recorder->error_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		return -1;

	close(fd);
	return 0;
}

void tracecmd_free_recorder(struct tracecmd_recorder *recorder)
{
	bool stream_failed = false;

	if (!recorder)
		return;

	if (recorder->max) {
		/* Need to put everything into fd1 */
		if (recorder->fd == recorder->fd1) {
			int ret;
			/*
			 * Crap, the older data is in fd2, and we need
			 * to append fd1 onto it, and then copy over to fd1
			 */
			ret = append_file(recorder->page_size,
					  recorder->fd2, recorder->fd1);
			/* Error on copying, then just keep fd1 */
			if (ret) {
				lseek(recorder->fd1, 0, SEEK_END);
				goto close;
			}
			lseek(recorder->fd1, 0, SEEK_SET);
			ftruncate(recorder->fd1, 0);
		}
		append_file(recorder->page_size, recorder->fd1, recorder->fd2);
	}
	if (recorder->compress) {
		if (recorder->stream_failed)
			stream_failed = true;
		if (recorder->compress_pending &&
		    tracecmd_compress_stream_block(recorder->compress))
			stream_failed = true;
		if (tracecmd_compress_stream_end(recorder->compress))
			stream_failed = true;
		tracecmd_compress_destroy(recorder->compress);
	}
	/*
	 * Finish the marker protocol described in trace-cmd-private.h.  The
	 * error marker is already in place, so only a stream that made it all
	 * the way here gets to clear it.  Everything else has to stay marked as
	 * failed, as the writer would otherwise read the compressed bytes as
	 * raw ring buffer pages.  It only compares how much it copied against
	 * the file size, which a compressed file would still pass.
	 */
	if (recorder->stream_compression && !stream_failed) {
		uint64_t size = recorder->raw_size;
		int fd;

		fd = open(recorder->raw_size_file,
			  O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd >= 0) {
			bool wrote_size;

			wrote_size = write(fd, &size, sizeof(size)) ==
				sizeof(size);
			close(fd);
			/*
			 * Dropping the error marker is the last step, so a raw
			 * size that was not written in full keeps the CPU file
			 * marked as failed.
			 */
			if (wrote_size)
				unlink(recorder->error_file);
		}
	}
	if (recorder->compress_tep)
		tep_free(recorder->compress_tep);
 close:
	free(recorder->raw_size_file);
	free(recorder->error_file);
	free(recorder->buf);
	tracefs_cpu_close(recorder->tcpu);

	if (recorder->fd1 >= 0)
		close(recorder->fd1);

	if (recorder->fd2 >= 0)
		close(recorder->fd2);

	free(recorder);
}

int tracecmd_recorder_set_compression(struct tracecmd_recorder *recorder,
				      const char *compression)
{
	const char *name = compression;

	if (!recorder || recorder->compress) {
		errno = EINVAL;
		return -1;
	}
	if (recorder->max) {
		errno = EINVAL;
		return -1;
	}
	/* Only a recorder writing to a file of its own can be marked */
	if (!recorder->raw_size_file || !recorder->error_file) {
		errno = EINVAL;
		return -1;
	}
	if (!name || !strcmp(name, "any"))
		name = NULL;
	if (!name || strcmp(name, "none")) {
		recorder->compress_tep = tep_alloc();
		if (!recorder->compress_tep) {
			errno = ENOMEM;
			return -1;
		}
		tep_set_file_bigendian(recorder->compress_tep,
				       tracecmd_host_bigendian());
		recorder->compress = tracecmd_compress_alloc(
			name, NULL, recorder->fd, recorder->compress_tep, NULL);
		if (!recorder->compress) {
			errno = ENOTSUP;
			goto fail;
		}
		/*
		 * The reader indexes into a decompressed chunk in units of
		 * the sub buffer size, so chunks must be a whole number of
		 * sub buffers.  Using the system page size here would cut
		 * chunks in the middle of a sub buffer whenever the tracing
		 * sub buffer is larger (see "trace-cmd record --subbuf-size").
		 */
		recorder->compress_block_size =
			TRACE_RECORD_COMPRESS_PAGES * (size_t)recorder->subbuf_size;
		/*
		 * Mark the CPU file as failed before a single byte is
		 * compressed, and clear the marker only once the whole stream
		 * has been written.  A recorder runs in its own process, so
		 * anything from a failed compression to a SIGKILL has to leave
		 * the marker behind, see trace-cmd-private.h.
		 */
		if (mark_stream_error(recorder))
			goto fail;
		/* Not every failure path of the helper sets errno */
		errno = 0;
		if (tracecmd_compress_stream_start(recorder->compress)) {
			if (!errno)
				errno = EIO;
			goto fail;
		}
		/*
		 * The compressor owns the output file descriptor, so the data
		 * has to be read into a buffer before it can be compressed.
		 * Splicing it straight into the file would bypass the
		 * compressor and corrupt the stream.
		 */
		recorder->flags |= TRACECMD_RECORD_NOSPLICE;
		recorder->stream_compression = true;
	}
	return 0;
fail:
	/*
	 * The error marker is left in place if it was created.  The stream start
	 * may have written part of the chunk count before failing, and the
	 * caller is free to carry on recording without compression, so the CPU
	 * file cannot be trusted either way.
	 */
	tracecmd_compress_destroy(recorder->compress);
	recorder->compress = NULL;
	tep_free(recorder->compress_tep);
	recorder->compress_tep = NULL;
	return -1;
}

static int set_nonblock(struct tracecmd_recorder *recorder)
{
	return tracefs_cpu_stop(recorder->tcpu);
}

static struct tracecmd_recorder *
create_buffer_recorder_fd2(int fd, int fd2, int cpu, unsigned flags,
			   struct tracefs_instance *instance, int maxkb, int tfd)
{
	struct tracecmd_recorder *recorder;
	bool nonblock = false;

	recorder = calloc(1, sizeof(*recorder));
	if (!recorder)
		return NULL;

	recorder->flags = flags;

	recorder->page_size = getpagesize();
	if (maxkb) {
		int kb_per_page = recorder->page_size >> 10;

		if (!kb_per_page)
			kb_per_page = 1;
		recorder->max = maxkb / kb_per_page;
		/* keep max half */
		recorder->max >>= 1;
		if (!recorder->max)
			recorder->max = 1;
	} else
		recorder->max = 0;

	recorder->count = 0;
	recorder->pages = 0;

	/* fd always points to what to write to */
	recorder->fd = fd;
	recorder->fd1 = fd;
	recorder->fd2 = fd2;

	if (recorder->flags & TRACECMD_RECORD_POLL)
		nonblock = true;

	if (tfd >= 0)
		recorder->tcpu = tracefs_cpu_alloc_fd(tfd, recorder->page_size, nonblock);
	else if (recorder->flags & TRACECMD_RECORD_NOSPLICE)
		recorder->tcpu = tracefs_cpu_open_mapped(instance, cpu, nonblock);
	else
		recorder->tcpu = tracefs_cpu_open(instance, cpu, nonblock);

	if (!recorder->tcpu)
		goto out_free;

	recorder->subbuf_size = tracefs_cpu_read_size(recorder->tcpu);

	/*
	 * The sub buffer size is set by the kernel and can be megabytes with
	 * "trace-cmd record --subbuf-size".  Keep it off the stack, as the
	 * read and the flush paths would otherwise nest several of them.
	 */
	recorder->buf = malloc(recorder->subbuf_size);
	if (!recorder->buf)
		goto out_free;

	return recorder;

 out_free:
	tracecmd_free_recorder(recorder);
	return NULL;
}

struct tracecmd_recorder *
tracecmd_create_buffer_recorder_fd2(int fd, int fd2, int cpu, unsigned flags,
				    struct tracefs_instance *instance, int maxkb)
{
	return create_buffer_recorder_fd2(fd, fd2, cpu, flags, instance, maxkb, -1);
}

struct tracecmd_recorder *
tracecmd_create_buffer_recorder_fd(int fd, int cpu, unsigned flags, struct tracefs_instance *instance)
{
	return tracecmd_create_buffer_recorder_fd2(fd, -1, cpu, flags, instance, 0);
}

static struct tracecmd_recorder *
__tracecmd_create_buffer_recorder(const char *file, int cpu, unsigned flags,
				  struct tracefs_instance *instance, int tfd, int maxkb)
{
	struct tracecmd_recorder *recorder;
	int fd, fd2 = -1;
	char *file2;

	fd = open(file, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0644);
	if (fd < 0)
		return NULL;

	if (maxkb) {
		int len = strlen(file);

		file2 = malloc(len + 3);
		if (!file2) {
			close(fd);
			return NULL;
		}

		sprintf(file2, "%s.1", file);

		fd2 = open(file2, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0644);
		if (fd2 < 0) {
			close(fd);
			unlink(file);
			free(file2);
			return NULL;
		}
	}

	recorder = create_buffer_recorder_fd2(fd, fd2, cpu, flags, instance, maxkb, tfd);
	if (!recorder) {
		close(fd);
		unlink(file);
		if (fd2 != -1)
			close(fd2);
	}
	if (recorder) {
		char *raw_size_file = NULL;
		char *error_file = NULL;

		if (asprintf(&raw_size_file, "%s%s", file,
			     TRACE_CMD_RAW_SIZE_SUFFIX) < 0)
			raw_size_file = NULL;
		if (raw_size_file &&
		    asprintf(&error_file, "%s%s", raw_size_file,
			     TRACE_CMD_REC_ERROR_SUFFIX) < 0)
			error_file = NULL;

		if (!error_file) {
			free(raw_size_file);
			tracecmd_free_recorder(recorder);
			recorder = NULL;
		} else {
			recorder->raw_size_file = raw_size_file;
			recorder->error_file = error_file;
			/*
			 * Stale markers from an interrupted streaming run must
			 * never make a later raw recording look precompressed,
			 * nor make it look like it failed.
			 */
			unlink(raw_size_file);
			unlink(error_file);
		}
	}

	if (fd2 != -1) {
		/* Unlink file2, we need to add everything to file at the end */
		unlink(file2);
		free(file2);
	}

	return recorder;
}

struct tracecmd_recorder *
tracecmd_create_buffer_recorder_maxkb(const char *file, int cpu, unsigned flags,
				      struct tracefs_instance *instance, int maxkb)
{
	struct tracecmd_recorder *recorder = NULL;
	char *file2;
	int len;
	int fd;
	int fd2;

	if (!maxkb)
		return tracecmd_create_buffer_recorder(file, cpu, flags, instance);

	len = strlen(file);
	file2 = malloc(len + 3);
	if (!file2)
		return NULL;

	sprintf(file2, "%s.1", file);

	fd = open(file, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0644);
	if (fd < 0)
		goto out;

	fd2 = open(file2, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0644);
	if (fd2 < 0)
		goto err;

	recorder = tracecmd_create_buffer_recorder_fd2(fd, fd2, cpu, flags, instance, maxkb);
	if (!recorder)
		goto err2;
 out:
	/* Unlink file2, we need to add everything to file at the end */
	unlink(file2);
	free(file2);

	return recorder;
 err2:
	close(fd2);
 err:
	close(fd);
	unlink(file);
	goto out;
}

struct tracecmd_recorder *
tracecmd_create_buffer_recorder(const char *file, int cpu, unsigned flags,
				struct tracefs_instance *instance)
{
	return __tracecmd_create_buffer_recorder(file, cpu, flags, instance, -1, 0);
}

/**
 * tracecmd_create_recorder_virt - Create a recorder reading tracing data
 * from the trace_fd file descriptor instead of from the local tracefs
 * @file: output filename where tracing data will be written
 * @cpu: which CPU is being traced
 * @flags: flags configuring the recorder (see TRACECMD_RECORDER_* enums)
 * @trace_fd: file descriptor from where tracing data will be read
 */
struct tracecmd_recorder *
tracecmd_create_recorder_virt(const char *file, int cpu, unsigned flags,
			      int trace_fd, int maxkb)
{
	return __tracecmd_create_buffer_recorder(file, cpu, flags, NULL, trace_fd, maxkb);
}

struct tracecmd_recorder *tracecmd_create_recorder_fd(int fd, int cpu, unsigned flags)
{
	return tracecmd_create_buffer_recorder_fd(fd, cpu, flags, NULL);
}

struct tracecmd_recorder *tracecmd_create_recorder(const char *file, int cpu, unsigned flags)
{
	return tracecmd_create_buffer_recorder(file, cpu, flags, NULL);
}

struct tracecmd_recorder *
tracecmd_create_recorder_maxkb(const char *file, int cpu, unsigned flags, int maxkb)
{
	return tracecmd_create_buffer_recorder_maxkb(file, cpu, flags, NULL, maxkb);
}

static inline void update_fd(struct tracecmd_recorder *recorder, int size)
{
	int fd;

	if (!recorder->max)
		return;

	recorder->count += size;

	if (recorder->count >= recorder->page_size) {
		recorder->pages += recorder->count / recorder->page_size;
		recorder->count = 0;
	}

	if (recorder->pages < recorder->max)
		return;

	recorder->pages = 0;

	fd = recorder->fd;

	/* Swap fd to next file. */
	if (fd == recorder->fd1)
		fd = recorder->fd2;
	else
		fd = recorder->fd1;

	/* Zero out the new file we are writing to */
	lseek(fd, 0, SEEK_SET);
	ftruncate(fd, 0);

	recorder->fd = fd;
}

/*
 * Returns -1 on error.
 *          or bytes of data read.
 */
static long compress_data(struct tracecmd_recorder *recorder, const char *buf, long r)
{
	size_t done = 0;

	while (done < (size_t)r) {
		size_t space = recorder->compress_block_size -
			recorder->compress_pending;
		size_t size = (size_t)r - done;

		if (size > space)
			size = space;
		/*
		 * The compression helpers do not set errno on every failure
		 * path.  The callers check errno to decide whether a negative
		 * return is retryable, so clear it first.  A leftover EINTR
		 * would make the caller retry a read that cannot be repeated,
		 * as the data is already out of the ring buffer.
		 */
		errno = 0;
		if (tracecmd_compress_buffer_write(recorder->compress,
						   buf + done, size))
			goto fail;
		done += size;
		recorder->compress_pending += size;
		recorder->raw_size += size;
		if (recorder->compress_pending ==
		    recorder->compress_block_size) {
			errno = 0;
			if (tracecmd_compress_stream_block(recorder->compress))
				goto fail;
			recorder->compress_pending = 0;
		}
	}

	return r;
fail:
	/*
	 * Data has been taken out of the ring buffer and cannot be recovered,
	 * so the stream is incomplete no matter what the caller does next.
	 */
	recorder->stream_failed = true;
	if (!errno)
		errno = EIO;
	return -1;
}

/*
 * A failed read or write leaves a gap in what was recorded.  The stream is
 * incomplete from here on, and the CPU file has to stay marked as failed so
 * that the writer does not store it as a complete recording.
 */
static long mark_failed(struct tracecmd_recorder *recorder, long ret)
{
	if (recorder->compress)
		recorder->stream_failed = true;
	return ret;
}

static long read_data(struct tracecmd_recorder *recorder)
{
	bool nonblock = recorder->stop;
	char *buf = recorder->buf;
	long left;
	long r, w;

	r = tracefs_cpu_read(recorder->tcpu, buf, nonblock);
	if (r < 0)
		return r;

	if (recorder->compress)
		return compress_data(recorder, buf, r);

	left = r;
	do {
		w = write(recorder->fd, buf + (r - left), left);
		if (w > 0) {
			left -= w;
			update_fd(recorder, w);
		}
	} while (w >= 0 && left);

	if (w < 0)
		r = w;

	return r;
}

/*
 * Returns -1 on error.
 *          or bytes of data read.
 */
static long direct_splice_data(struct tracecmd_recorder *recorder)
{
	bool nonblock = recorder->stop;
	return tracefs_cpu_pipe(recorder->tcpu, recorder->fd, nonblock);
}

static long move_data(struct tracecmd_recorder *recorder)
{
	bool nonblock = recorder->stop;
	long ret;

	if (recorder->flags & TRACECMD_RECORD_NOSPLICE)
		return read_data(recorder);

	if (recorder->flags & TRACECMD_RECORD_NOBRASS)
		return direct_splice_data(recorder);

	ret = tracefs_cpu_write(recorder->tcpu, recorder->fd, nonblock);
	if (ret > 0)
		update_fd(recorder, ret);
	return ret;
}

/*
 * Read out the remaining data of the ring buffer.  The recording paths only
 * move whole sub buffers and leave a partial tail behind, which is what the
 * tracefs flush helpers pick up.
 *
 * Returns the number of bytes flushed, or negative on error.
 */
static long flush_data(struct tracecmd_recorder *recorder)
{
	long ret;

	if (!recorder->compress)
		return tracefs_cpu_flush_write(recorder->tcpu, recorder->fd);

	/*
	 * A streaming compressor owns the output fd, so the data cannot be
	 * written to it directly.  Read it out and feed the compressor.
	 */
	ret = tracefs_cpu_flush(recorder->tcpu, recorder->buf);
	if (ret <= 0)
		return ret;

	return compress_data(recorder, recorder->buf, ret);
}

long tracecmd_flush_recording(struct tracecmd_recorder *recorder, bool finish)
{
	long total = 0;
	long wrote = 0;
	long ret;

	if (!recorder)
		return 0;

	if (!finish) {
		ret = flush_data(recorder);
		if (ret < 0)
			return mark_failed(recorder, ret);
		return ret;
	}

	/*
	 * A ring buffer that could not be switched to non blocking may still
	 * have data in it when the loop below reads zero, which would leave the
	 * stream short of what was recorded.
	 */
	if (set_nonblock(recorder) < 0)
		mark_failed(recorder, -1);

	do {
		ret = flush_data(recorder);
		if (ret > 0) {
			wrote += ret;
			continue;
		}
		/*
		 * An interrupted read has not consumed anything, so it can be
		 * repeated.  tracecmd_start_recording() does the same, and the
		 * negative return is now reported to the caller.
		 */
		if (ret < 0 && errno == EINTR && !recorder->stream_failed)
			ret = 1;
	} while (ret > 0);

	/*
	 * The sub buffer padding is part of the raw recording format.  With a
	 * streaming compressor the recorded bytes are already in its input
	 * buffer and the chunk framing keeps track of the sizes, so writing
	 * padding here is both unnecessary and would corrupt the stream.
	 */
	if (!recorder->compress) {
		int err = errno;

		wrote &= recorder->subbuf_size - 1;
		if (wrote) {
			memset(recorder->buf, 0, recorder->subbuf_size);
			write(recorder->fd, recorder->buf,
			      recorder->subbuf_size - wrote);
			total += recorder->subbuf_size;
		}
		/* The padding write must not hide why the flush failed */
		errno = err;
	}

	/*
	 * Report the failure only after the recording has been padded, so that
	 * the output is left in the same state as after a successful flush.
	 */
	if (ret < 0)
		return mark_failed(recorder, ret);

	return total;
}

int tracecmd_start_recording(struct tracecmd_recorder *recorder, unsigned long sleep)
{
	struct timespec req = {
		.tv_sec = sleep / 1000000,
		.tv_nsec = (sleep % 1000000) * 1000,
	};
	long read = 1;
	long ret;

	recorder->stop = 0;

	do {
		/* Only sleep if we did not read anything last time */
		if (!read && sleep)
			nanosleep(&req, NULL);

		read = 0;
		do {
			ret = move_data(recorder);
			if (ret < 0) {
				if (errno == EINTR)
					continue;
				if ((recorder->flags & TRACECMD_RECORD_POLL) &&
				    errno == EAGAIN)
					continue;
				return mark_failed(recorder, ret);
			}
			read += ret;
		} while (ret > 0 && !recorder->stop);
	} while (!recorder->stop);

	/* Flush out the rest */
	ret = tracecmd_flush_recording(recorder, true);

	if (ret < 0)
		return ret;

	return 0;
}

int tracecmd_stop_recording(struct tracecmd_recorder *recorder)
{
	if (!recorder)
		return -1;

	recorder->stop = 1;

	return set_nonblock(recorder);
}
