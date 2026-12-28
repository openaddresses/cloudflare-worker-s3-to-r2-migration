import { Hono } from 'hono';
import { cache } from 'hono/cache';
import { cors } from 'hono/cors';
import { AwsClient } from 'aws4fetch';

// Define environment interface
interface Env {
    R2: R2Bucket;
    R2_OBJECT_PREFIX: string;
    OA_USAGE: KVNamespace;
    AWS_ACCESS_KEY_ID: string;
    AWS_SECRET_ACCESS_KEY: string;
    AWS_SERVICE: string;
    AWS_DEFAULT_REGION: string;
    AWS_S3_BUCKET: string;
    AWS_S3_BUCKET_SCHEME: string;
    // R2 credentials for presigned URLs
    R2_ACCESS_KEY_ID: string;
    R2_SECRET_ACCESS_KEY: string;
    R2_ENDPOINT: string;
    R2_BUCKET_NAME: string;
}

interface UsageData {
    usage: number;
    timestamp: number;
}

const MAX_USAGE = 5 * 1024 * 1024 * 1024; // 5 GB
const USAGE_WINDOW = 24 * 60 * 60 * 1000; // 24 hours

const hostToBucketMapping = {
    'v2.openaddresses.io': {
        s3_bucket: 'v2.openaddresses.io',
        block_root: true,
    },
    'results.openaddresses.io': {
        s3_bucket: 'results.openaddresses.io',
        index_file: 'index.html',
        cache_control: 'public, max-age=604800, immutable',
        // Pages here use relative links, which break if the browser is redirected to R2
        serve_direct: true,
    },
    'data.openaddresses.io': {
        s3_bucket: 'data.openaddresses.io',
        block_root: true,
    },
};

const amzRedirectLocationHeaderName = 'x-amz-website-redirect-location';

// Extract client fingerprint from request
function getClientFingerprint(request: Request): string {
    const tlsFingerprint = request.cf.tlsClientExtensionsSha1 || 'unknown';
    const asn = request.cf.asn || 'unknown';

    // Combine TLS fingerprint with ASN for more accurate identification
    return `${tlsFingerprint}:${asn}`;
}

// Track usage by fingerprint
async function trackFingerprintUsage(env: Env, request: Request, bytes: number): Promise<void> {
    const fingerprint = getClientFingerprint(request);
    const fingerprintKey = `fp:${fingerprint}`;

    const usageData = await env.OA_USAGE.get(fingerprintKey, { type: 'json' }) as UsageData | null;
    const now = Date.now();
    let newUsage = bytes;

    if (usageData) {
        const { usage, timestamp } = usageData;
        if (now - timestamp <= USAGE_WINDOW) {
            newUsage += usage;
        }
    }

    await env.OA_USAGE.put(
        fingerprintKey,
        JSON.stringify({
            usage: newUsage,
            timestamp: now,
        })
    );
}

// Check if client exceeds limits
async function checkFingerprintUsage(env: Env, request: Request): Promise<boolean> {
    const fingerprint = getClientFingerprint(request);
    const fingerprintKey = `fp:${fingerprint}`;

    const usageData = await env.OA_USAGE.get(fingerprintKey, { type: 'json' }) as UsageData | null;
    if (!usageData) return false;

    const { usage, timestamp } = usageData;
    const now = Date.now();

    if (now - timestamp > USAGE_WINDOW) return false;

    // If the same TLS fingerprint is downloading a lot across different IPs, it's likely abuse
    return usage >= MAX_USAGE;
}

function sanitizePath(path: string): string {
    // Remove any control characters and non-ASCII characters
    let sanitized = path.replace(/[\x00-\x1F\x7F-\xFF]/g, '');

    // Remove any URL-encoded versions of control characters
    sanitized = sanitized.replace(/%[0-1][0-9A-Fa-f]/g, '');

    // Normalize multiple slashes to a single slash
    sanitized = sanitized.replace(/\/+/g, '/');

    // Prevent directory traversal attempts
    sanitized = sanitized
        .split('/')
        .filter((part) => {
            return part !== '..' && part !== '.';
        })
        .join('/');

    // Optional: Only allow specific characters
    sanitized = sanitized.replace(/[^a-zA-Z0-9_\-\.\/]/g, '');

    return sanitized;
}

// Generate presigned URL for R2 object
async function generateR2PresignedUrl(env: Env, objectName: string): Promise<string> {
    // Create AWS client for R2 with proper credentials
    const r2 = new AwsClient({
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        service: 's3',
        region: 'auto',
    });

    // Build the URL with X-Amz-Expires query parameter
    const baseUrl = `${env.R2_ENDPOINT}/${env.R2_BUCKET_NAME}/${objectName}`;
    const presignedUrl = `${baseUrl}?X-Amz-Expires=7200`; // 2 hours = 7200 seconds

    console.log(`Generating presigned URL for R2 object: ${baseUrl}`);

    // Create request with X-Amz-Expires query parameter
    const request = new Request(presignedUrl, {
        method: 'GET',
    });

    // Sign the request with signQuery: true to put signature in query params
    const signedRequest = await r2.sign(request, {
        aws: { signQuery: true },
    });

    return signedRequest.url;
}

// Serve PMTiles directly from R2 with range request and CORS support
async function handlePmtiles(c: any, env: Env, r2objectName: string): Promise<Response> {
    const req = c.req;

    // Parse Range header
    const rangeHeader = req.header('Range');
    let r2Options: R2GetOptions = {};
    if (rangeHeader) {
        const match = rangeHeader.match(/^bytes=(\d+)-(\d+)?$/);
        if (match) {
            const offset = parseInt(match[1], 10);
            const end = match[2] ? parseInt(match[2], 10) : undefined;
            r2Options.range = end !== undefined
                ? { offset, length: end - offset + 1 }
                : { offset };
        }
    }

    if (req.method === 'HEAD') {
        const head = await env.R2.head(r2objectName);
        if (!head) {
            return c.text('Not Found', 404);
        }
        return new Response(null, {
            status: 200,
            headers: {
                'Content-Length': head.size.toString(),
                'Content-Type': 'application/octet-stream',
                'Accept-Ranges': 'bytes',
                'ETag': head.etag,
            },
        });
    }

    const obj = await env.R2.get(r2objectName, r2Options);
    if (!obj) {
        return c.text('Not Found', 404);
    }

    const headers: Record<string, string> = {
        'Content-Type': 'application/octet-stream',
        'Accept-Ranges': 'bytes',
        'ETag': obj.etag,
        'Cache-Control': 'public, max-age=86400',
    };

    if (rangeHeader && r2Options.range) {
        const range = r2Options.range as { offset: number; length?: number };
        const start = range.offset;
        const length = range.length || (obj.size);
        const end = start + length - 1;
        headers['Content-Range'] = `bytes ${start}-${end}/${obj.size}`;
        headers['Content-Length'] = length.toString();
        return new Response(obj.body, { status: 206, headers });
    }

    headers['Content-Length'] = obj.size.toString();
    return new Response(obj.body, { status: 200, headers });
}

// Create Hono app
const app = new Hono<{ Bindings: Env }>();

// Global middleware
app.use(async (c, next) => {
    const ip = c.req.header('CF-Connecting-IP');
    if (!ip) {
        return c.text('IP address not found', 400);
    }

    await next();
});

// Hono cache middleware for non-pmtiles responses.
// PMTiles are skipped here because this middleware doesn't handle Range requests;
// they still get edge-cached via Cache-Control headers set in handlePmtiles.
app.use('*', async (c, next) => {
    if (new URL(c.req.url).pathname.endsWith('.pmtiles')) {
        return next();
    }
    return cache({
        cacheName: 'default',
        cacheControl: 'public, max-age=3600',
    })(c, next);
});

// CORS middleware for PMTiles range requests
app.use('*', async (c, next) => {
    if (new URL(c.req.url).pathname.endsWith('.pmtiles')) {
        return cors({
            origin: '*',
            allowMethods: ['GET', 'HEAD', 'OPTIONS'],
            allowHeaders: ['Range'],
            exposeHeaders: ['Content-Length', 'Content-Range', 'Accept-Ranges'],
            maxAge: 86400,
        })(c, next);
    }
    return next();
});

// Main handler
app.on(['GET', 'HEAD'], '*', async (c) => {
    const { req, env } = c;

    const url = new URL(req.url);
    const hostName = url.hostname;
    let s3objectName = url.pathname.slice(1);
    s3objectName = sanitizePath(s3objectName);

    // Block requests with control characters or non-ASCII characters
    if (/[\x00-\x1F\x7F-\xFF]/.test(s3objectName) || /%[0-1][0-9A-Fa-f]/.test(s3objectName)) {
        return c.text('Invalid request', 400);
    }

    const config = hostToBucketMapping[hostName];
    if (!config) {
        return c.text('Unknown host', 404);
    }

    if (s3objectName == '' || s3objectName.endsWith('/')) {
        if (config.block_root) {
            return c.text('Bad Request', 400);
        }

        if (config.index_file && (s3objectName == '' || s3objectName.endsWith('/'))) {
            s3objectName += config.index_file;
        }
    }

    const r2prefix = config.s3_bucket + '/';
    const r2objectName = r2prefix + s3objectName;

    if (r2objectName === '') {
        return c.text('Bad Request', 400);
    }

    // Serve .pmtiles directly from R2 with range request support
    if (s3objectName.endsWith('.pmtiles')) {
        return handlePmtiles(c, env, r2objectName);
    }

    // For non-pmtiles, only allow GET
    if (req.method !== 'GET') {
        return c.text('Method Not Allowed', 405);
    }

    const cache = caches.default;
    const cacheKey = new Request(req.url, req);
    const overallCacheResponse = await cache.match(cacheKey);

    if (overallCacheResponse) {
        console.log('Cache matched');
        return overallCacheResponse;
    }

    const objHeadResp = await env.R2.head(r2objectName);

    if (objHeadResp === null) {
        // Instead of spamming S3 with requests, just return 404 at this point
        if (s3objectName.startsWith('runs/')) {
            const resp = new Response(`Object ${s3objectName} not found`, { status: 404 });
            c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
            console.log(`R2 miss for ${r2objectName}, not checking S3`);
            return resp;
        }

        const fingerprintExceedsLimits = await checkFingerprintUsage(env, req.raw);
        if (fingerprintExceedsLimits) {
            console.log(`Download limit exceeded for ${req.header('CF-Connecting-IP')}`);
            return new Response('Download limit exceeded', { status: 429 });
        }

        console.log(`Fetching from S3: s3://${config.s3_bucket}/${s3objectName}`);

        const aws = new AwsClient({
            accessKeyId: env.AWS_ACCESS_KEY_ID,
            secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
            service: env.AWS_SERVICE,
            region: env.AWS_DEFAULT_REGION,
        });

        // Set up AbortController for 20s timeout
        const abortController = new AbortController();
        const timeoutId = setTimeout(() => abortController.abort(), 20000);

        // Add custom User-Agent header
        const requestToSign = new Request(
            `https://s3.us-east-1.amazonaws.com/${config.s3_bucket}/${s3objectName}`,
            {
                headers: {
                    'User-Agent': 'OpenAddresses-Cloudflare-Worker/1.0',
                },
                signal: abortController.signal,
            }
        );
        let s3Object;
        try {
            const signedRequest = await aws.sign(requestToSign);
            s3Object = await fetch(signedRequest);
        } catch (err) {
            if (err.name === 'AbortError') {
                const resp = new Response(`Upstream S3 fetch timed out after 20s`, { status: 504 });
                c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
                return resp;
            }
            throw err;
        } finally {
            clearTimeout(timeoutId);
        }

        if (s3Object.status === 404) {
            const resp = new Response(`Object ${s3objectName} not found`, { status: 404 });
            c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
            return resp;
        }

        // Anything else that isn't the object (403, 500, ...) must not be saved to R2 as if it were
        if (!s3Object.ok) {
            console.log(`S3 returned ${s3Object.status} for s3://${config.s3_bucket}/${s3objectName}`);
            return new Response('Upstream error', { status: s3Object.status });
        }

        const customMetadata = {};
        const redirectTo = s3Object.headers.get(amzRedirectLocationHeaderName);
        if (redirectTo) {
            customMetadata[amzRedirectLocationHeaderName] = redirectTo;
        }

        // Track S3 data usage per IP address
        const contentLength = parseInt(s3Object.headers.get('content-length') || '0', 10);
        if (contentLength > 0) {
            await trackFingerprintUsage(env, req.raw, contentLength);
        }

        // Split the stream into two - one for R2 storage, one for client response
        const [streamForR2, streamForClient] = s3Object.body.tee();

        // Save to R2 asynchronously while streaming to client
        c.executionCtx.waitUntil(
            env.R2.put(r2objectName, streamForR2, {
                httpMetadata: s3Object.headers,
                customMetadata: customMetadata,
            })
        );

        if (redirectTo) {
            const resp = Response.redirect(redirectTo, 302);
            c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
            return resp;
        }

        // Stream S3 response directly to client using the second stream
        const newResponse = new Response(streamForClient, s3Object);
        if (config.cache_control) {
            newResponse.headers.set('cache-control', config.cache_control);
        }

        c.executionCtx.waitUntil(cache.put(cacheKey, newResponse.clone()));

        return newResponse;
    }

    // If object exists in R2, handle redirects first
    if (objHeadResp.customMetadata[amzRedirectLocationHeaderName]) {
        console.log(`R2 says to redirect to ${objHeadResp.customMetadata[amzRedirectLocationHeaderName]}`);
        const resp = Response.redirect(objHeadResp.customMetadata[amzRedirectLocationHeaderName], 302);
        c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
        return resp;
    }

    if (config.serve_direct) {
        const object = await env.R2.get(r2objectName);
        if (object === null) {
            return c.text('Not Found', 404);
        }

        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set('etag', object.httpEtag);
        headers.set('cache-control', config.cache_control);
        const resp = new Response(object.body, {
            headers,
            encodeBody: object.httpMetadata?.contentEncoding ? 'manual' : 'automatic',
        });
        c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
        return resp;
    }

    // Generate presigned URL for R2 object and redirect
    try {
        const presignedUrl = await generateR2PresignedUrl(env, r2objectName);
        console.log(`Redirecting to R2 presigned URL for object: ${r2objectName}`);
        const resp = Response.redirect(presignedUrl, 302);
        c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
        return resp;
    } catch (error) {
        console.error(`Failed to generate presigned URL for ${r2objectName}:`, error);
        const resp = new Response('Failed to generate access URL', { status: 500 });
        c.executionCtx.waitUntil(cache.put(cacheKey, resp.clone()));
        return resp;
    }
});

export default app;
