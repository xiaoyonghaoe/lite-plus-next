package proxy

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const xrayInterceptorAppTag = "lite-plus-next.xray.interceptor.dispatcher"

type xrayInterceptorCtxKey struct{}

func withXrayInterceptor(ctx context.Context, in *Interceptor) context.Context {
	return context.WithValue(ctx, xrayInterceptorCtxKey{}, in)
}

func xrayInterceptorFromContext(ctx context.Context) *Interceptor {
	if ctx == nil {
		return nil
	}
	in, _ := ctx.Value(xrayInterceptorCtxKey{}).(*Interceptor)
	return in
}

func init() {
	// Register a clean, reflection-free, unsafe-free routing.Dispatcher wrapper via
	// Xray's official common.RegisterConfig extension point.
	common.Must(common.RegisterConfig((*wrapperspb.StringValue)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		sv, ok := config.(*wrapperspb.StringValue)
		if !ok || sv.GetValue() != xrayInterceptorAppTag {
			return nil, fmt.Errorf("unexpected xray interceptor config: %v", config)
		}
		inner := new(dispatcher.DefaultDispatcher)
		if err := xraycore.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, _ dns.Client) error {
			return inner.Init(&dispatcher.Config{}, om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return &interceptingXrayDispatcher{
			DefaultDispatcher: inner,
			interceptor:       xrayInterceptorFromContext(ctx),
		}, nil
	}))
}

type interceptingXrayDispatcher struct {
	*dispatcher.DefaultDispatcher
	interceptor *Interceptor
}

func (d *interceptingXrayDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

func (d *interceptingXrayDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*transport.Link, error) {
	if d.interceptor == nil {
		return d.DefaultDispatcher.Dispatch(ctx, dest)
	}
	meta, ok := d.extractMeta(ctx, dest)
	if !ok {
		return d.DefaultDispatcher.Dispatch(ctx, dest)
	}

	// Disable kernel splice so all bytes flow cleanly through our single-layer accounting wrapper.
	disableXraySplice(ctx)

	lc := &xrayLinkCloser{conn: inboundConnFromContext(ctx)}
	sess, err := d.interceptor.InterceptSession(lc, meta)
	if err != nil {
		return nil, err
	}

	link, err := d.DefaultDispatcher.Dispatch(ctx, dest)
	if err != nil {
		_ = sess.Close()
		return nil, err
	}

	lc.attach(link.Reader, link.Writer)
	context.AfterFunc(ctx, func() {
		_ = sess.Close()
	})

	// On the inbound link returned by Dispatch:
	// - Inbound writes client upload bytes into link.Writer
	// - Inbound reads target download bytes from link.Reader
	wrapped := &transport.Link{
		Reader: &meteredXrayReader{Reader: link.Reader, sess: sess, upload: false},
		Writer: &meteredXrayWriter{Writer: link.Writer, sess: sess, upload: true},
	}
	return wrapped, nil
}

func (d *interceptingXrayDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error {
	if d.interceptor == nil || link == nil {
		return d.DefaultDispatcher.DispatchLink(ctx, dest, link)
	}
	meta, ok := d.extractMeta(ctx, dest)
	if !ok {
		return d.DefaultDispatcher.DispatchLink(ctx, dest, link)
	}

	disableXraySplice(ctx)

	lc := &xrayLinkCloser{conn: inboundConnFromContext(ctx)}
	lc.attach(link.Reader, link.Writer)
	sess, err := d.interceptor.InterceptSession(lc, meta)
	if err != nil {
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return err
	}

	// On the outbound link passed into DispatchLink:
	// - Outbound reads client upload bytes from link.Reader
	// - Outbound writes target download bytes into link.Writer
	wrapped := &transport.Link{
		Reader: &meteredXrayReader{Reader: link.Reader, sess: sess, upload: true},
		Writer: &meteredXrayWriter{Writer: link.Writer, sess: sess, upload: false},
	}
	err = d.DefaultDispatcher.DispatchLink(ctx, dest, wrapped)
	_ = sess.Close()
	return err
}

func (d *interceptingXrayDispatcher) extractMeta(ctx context.Context, dest xnet.Destination) (ConnMeta, bool) {
	in := session.InboundFromContext(ctx)
	if in == nil {
		return ConnMeta{}, false
	}
	authUser := ""
	if in.User != nil {
		authUser = in.User.Email
	}
	clientIP := ""
	if in.Source.Address != nil {
		clientIP = in.Source.Address.String()
	}
	targetDomain := ""
	if dest.Address != nil && dest.Address.Family().IsDomain() {
		targetDomain = dest.Address.Domain()
	}
	meta := d.interceptor.ResolveMeta(in.Tag, authUser, clientIP, targetDomain)
	if meta.UserID == "" && meta.InboundID == "" {
		return ConnMeta{}, false
	}
	return meta, true
}

func disableXraySplice(ctx context.Context) {
	if in := session.InboundFromContext(ctx); in != nil {
		in.CanSpliceCopy = 3
	}
	for _, out := range session.OutboundsFromContext(ctx) {
		if out != nil {
			out.CanSpliceCopy = 3
		}
	}
}

func inboundConnFromContext(ctx context.Context) io.Closer {
	if in := session.InboundFromContext(ctx); in != nil && in.Conn != nil {
		return in.Conn
	}
	return nil
}

type xrayLinkCloser struct {
	mu     sync.Mutex
	conn   io.Closer
	reader buf.Reader
	writer buf.Writer
}

func (c *xrayLinkCloser) attach(r buf.Reader, w buf.Writer) {
	c.mu.Lock()
	c.reader = r
	c.writer = w
	c.mu.Unlock()
}

func (c *xrayLinkCloser) Close() error {
	c.mu.Lock()
	r, w, conn := c.reader, c.writer, c.conn
	c.mu.Unlock()
	if w != nil {
		_ = common.Close(w)
		common.Interrupt(w)
	}
	if r != nil {
		common.Interrupt(r)
	}
	if conn != nil {
		_ = conn.Close()
	}
	return nil
}

type meteredXrayReader struct {
	buf.Reader
	sess   *InterceptedSession
	upload bool
}

func (r *meteredXrayReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	r.account(mb)
	return mb, err
}

func (r *meteredXrayReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	var mb buf.MultiBuffer
	var err error
	if tr, ok := r.Reader.(buf.TimeoutReader); ok {
		mb, err = tr.ReadMultiBufferTimeout(timeout)
	} else {
		mb, err = r.Reader.ReadMultiBuffer()
	}
	r.account(mb)
	return mb, err
}

func (r *meteredXrayReader) Interrupt() {
	common.Interrupt(r.Reader)
	r.sess.Flush()
}

func (r *meteredXrayReader) account(mb buf.MultiBuffer) {
	if mb.IsEmpty() {
		return
	}
	n := mb.Len()
	if n <= 0 {
		return
	}
	_ = r.sess.WaitRateLimit(context.Background(), int(n))
	if r.upload {
		r.sess.AddUpload(int64(n))
	} else {
		r.sess.AddDownload(int64(n))
	}
}

type meteredXrayWriter struct {
	buf.Writer
	sess   *InterceptedSession
	upload bool
}

func (w *meteredXrayWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len()
	if n > 0 {
		if err := w.sess.WaitRateLimit(context.Background(), int(n)); err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
	}
	err := w.Writer.WriteMultiBuffer(mb)
	if err == nil && n > 0 {
		if w.upload {
			w.sess.AddUpload(int64(n))
		} else {
			w.sess.AddDownload(int64(n))
		}
	}
	return err
}

func (w *meteredXrayWriter) Close() error {
	err := common.Close(w.Writer)
	w.sess.Flush()
	return err
}

func (w *meteredXrayWriter) Interrupt() {
	common.Interrupt(w.Writer)
	w.sess.Flush()
}
