// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

// Package stream reads BPF ring and perf buffers as Go events.
//
// The bpf package exposes the libbpf readers, which call a function for each
// record and leave the loop to the caller. This package adds the shape most
// Go programs want: a goroutine polls one map's reader, each record is
// copied into a bounded channel, and the stream counts the records it drops
// when that channel is full. One stream reads one map; a program with
// several maps creates one stream for each, or uses bpf.RingBuffer.Add to
// read them in one epoll set.
//
// A stream owns its reader and must be closed before the Object that owns
// the map, as the bpf readers are. Close stops the goroutine, closes the
// events channel and releases the reader, and it is idempotent. A stream
// that stops on a poll error closes its channel too; Err returns the error.
//
// Both streams drop the new record when the channel is full and count it in
// DroppedByChannel. A blocking send would stop the poller, fill the ring and
// turn a visible Go drop into an invisible kernel drop. The ring buffer
// keeps no count of the records the kernel refused, so a program that needs
// that count increments a map or a global when its reservation fails. The
// perf buffer reports the records the kernel lost through Lost.
package stream
