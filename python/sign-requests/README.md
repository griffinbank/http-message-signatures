# Griffin API Request Signing - Python Example

This example demonstrates how to sign API requests to Griffin using Python and the `http-message-signatures` library.

## Prerequisites

- Python 3.8 or later
- An API key from Griffin
- An Ed25519 or EC P-521 key pair registered with Griffin

## Generating a Key Pair

Griffin accepts Ed25519 keys and EC P-521 keys (signed with ECDSA and SHA-512, the JWS algorithm `ES512`). The example picks the algorithm from the type of your private key.

To generate an Ed25519 key pair with `openssl`:

```bash
openssl genpkey -algorithm ed25519 -out private_key.pem -outpubkey public_key.pem
```

To generate an EC P-521 key pair:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -pkeyopt ec_param_enc:named_curve -out private_key.pem
openssl pkey -in private_key.pem -pubout -out public_key.pem
```

Follow our [documentation](https://docs.griffin.com/docs/guides/how-to-create-message-signatures/) for a step by step on registering your public key.

> [!IMPORTANT]  
> Store your private key securely and protect it from unauthorized access.
> Check out [Griffin's recommended security practices](https://docs.griffin.com/docs/introduction/api-security-overview/index.html#recommended-security-practices).

## Setup

1. Install the required dependencies:

```bash
python -m venv myenv
source myenv/bin/activate
pip install requests 'http-message-signatures>=3.1,<4' cryptography
```

2. Set the required environment variables:

```bash
export GRIFFIN_API_KEY="your_api_key"
export GRIFFIN_KEY_ID="your_key_id"
export GRIFFIN_PRIVATE_KEY_PATH="path/to/your/private_key.pem"
```

If you don't set `GRIFFIN_PRIVATE_KEY_PATH`, the code will look for `private_key.pem` in the current directory.

## Running the Example

To run the example:

```bash
python main.py
```

This will:
1. Load your Ed25519 or EC P-521 private key
2. Create and sign a request to Griffin's message signature verification endpoint
3. Print the response and request headers for debugging

## Troubleshooting

If you encounter errors:

- Check that your environment variables are set correctly
- Ensure your private key is a valid Ed25519 or EC P-521 key in PKCS#8 PEM format
- Verify that your key ID matches the one registered with Griffin
- Check the request headers in the debug output to ensure they're formatted correctly

## Disclaimer

> [!IMPORTANT]
> The external libraries used in this example (such as `http-message-signatures` and `cryptography`) have not undergone a thorough security review by Griffin. While we provide these examples for convenience, we do not endorse any third-party libraries and are not liable for any security issues or bugs they may contain. You should conduct your own review of any libraries before using them in production.

## Additional Resources

- [Griffin's API Documentation](https://docs.griffin.com/docs/introduction/get-started-with-the-api)
- [Griffin's Message Signatures guide](https://docs.griffin.com/docs/guides/how-to-create-message-signatures)
- [Griffin's API Security guide](https://docs.griffin.com/docs/introduction/api-security-overview)
- [http-message-signatures Library](https://pypi.org/project/http-message-signatures/)

