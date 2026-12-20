# In The Cuisine 🍽️

**In The Cuisine** is a food-delivery application for discovering local restaurants, browsing menus, building a cart and following a simulated order from checkout to delivery.

This repository is being developed as a full-stack learning project with a **React + TypeScript frontend**, a **FastAPI backend**, **PostgreSQL** for persistent data, and **Kafka** for the planned event-driven checkout workflow.

> \\\*\\\*Project status:\\\*\\\* In development. The features below describe the agreed product scope, \\\*\\\*not a claim that every feature is implemented\\\*\\\*. Authentication, payment and order events must be tested before any production use.

## Product scope

### Epic 1: Account access and profile management

* Register with full name, email, UK phone number and password.
* Sign in with email/password or Google.
* Rate-limit password login attempts.
* Maintain sessions using securely managed access and refresh tokens.
* Log out and revoke the active refresh session.
* View and update the customer's name, phone and saved delivery address.
* Reuse backend `get\\\_current\\\_user` and frontend `api.ts` in protected features.

### Epic 2: Restaurant discovery and cart

* Browse restaurants and food menus.
* Search restaurants or dishes.
* Filter by cuisine, food category and dietary preferences.
* Add items, change quantities, remove items and add item-specific notes.
* Keep the cart limited to **one restaurant**; confirm before replacing an existing cart.
* Browse and build a cart as a guest, then sign in at checkout without losing the cart.

### Epic 3: Checkout and order tracking

* Require authentication at checkout.
* Show an order review, including the cart, fees and total.
* Prefill saved delivery details and permit order-specific overrides.
* Revalidate availability, quantities and prices on the backend.
* Create orders and reliably publish an `order\\\_placed` event to Kafka.
* Simulate payment through a consumer with one initial attempt and up to three retries; route exhausted failures to a dead-letter topic.
* Confirm orders **only after successful mock payment**.
* Simulate status progression: **Placed → Paid → Preparing → Out for delivery → Delivered**. Advance after payment at 30-second intervals and save notifications for status changes.

**Not in scope:** real payments, restaurant fulfilment, courier dispatch and live GPS tracking.

## Agreed architectural rules

1. **Guest cart:** Browsing and cart management do not require login. Checkout does.
2. **Filters:** Use **OR within a filter group** and **AND across different groups**. Example: `(Italian OR Indian) AND (Vegan OR Vegetarian) AND Pizza`.
3. **Cart ownership:** Epic 2 owns item additions, removals, notes, quantities and the one-restaurant rule. Epic 3 only reviews the cart and creates an order.
4. **Payment confirmation:** Creating an order is not successful payment. Show the green confirmation banner only when the backend reports `Paid`.
5. **Reliable events:** Use a transactional outbox or equivalent reliable publication mechanism and idempotent Kafka consumers to avoid duplicate effects.

## Technology stack

|Layer|Technology|Purpose|
|-|-|-|
|Frontend|React, TypeScript, CSS|User interface and client-side validation|
|Backend|Python, FastAPI, Pydantic|API endpoints, validation and authorisation|
|Persistence|PostgreSQL, SQLAlchemy, Alembic|Data storage and schema migrations|
|Event streaming|Apache Kafka|Order, payment and simulated status events|
|Supporting infrastructure|Redis (planned for login rate limiting)|Shared login-attempt counters|

## Repository organisation

The target structure is shown below. **The exact paths may differ until the repository has been fully organised.**

```text
In-The-Cuisine/
├── frontend/
│   └── src/
│       ├── components/       # Reusable UI
│       ├── pages/            # Homepage, login, menus, checkout, profile
│       ├── hooks/            # Reusable state and behaviour
│       ├── context/          # Authentication state
│       ├── services/         # API client and typed requests
│       └── types/            # Shared frontend types
├── backend/
│   ├── app/
│   │   ├── models/           # SQLAlchemy models
│   │   ├── schemas/          # Pydantic request/response schemas
│   │   ├── routers/          # FastAPI endpoints
│   │   ├── core/             # Configuration and security
│   │   └── dependencies/     # get\\\_current\\\_user and shared dependencies
│   ├── alembic/              # Database migrations
│   └── tests/                # Backend tests
└── README.md
```

## Getting started (local development)

### Prerequisites

* Python and a compatible virtual environment
* Node.js and npm
* PostgreSQL
* Kafka and Redis when developing the corresponding features
* Environment configuration for the database and FastAPI; Google OAuth credentials only when testing Google sign-in

### Backend

From `backend/`, activate your virtual environment, install dependencies using the dependency file maintained by the project, configure your local environment, then apply migrations and start FastAPI. For a backend using `requirements.txt`, the typical commands are:

```bash
python -m venv .venv
# Windows PowerShell: .venv\\\\Scripts\\\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

> These commands assume `backend/requirements.txt`, `backend/alembic.ini` and `backend/app/main.py` exist. Adjust for the repository's actual entry point and dependency manager.

### Frontend

From `frontend/` (for a Vite-based React application):

```bash
npm install
npm run dev
```

Use the local URL printed by Vite. If your frontend resides in a different folder, run the commands there.

### Environment variables

Create your local configuration from the repository's environment template when one is available. Example variable names (adapt to the actual settings module):

```dotenv
# Backend only: example names, not real credentials
DATABASE\\\_URL=postgresql+psycopg://USER:PASSWORD@localhost:5432/in\\\_the\\\_cuisine
JWT\\\_SECRET\\\_KEY=REPLACE\\\_WITH\\\_A\\\_SECURE\\\_RANDOM\\\_VALUE
# Add Redis, Kafka and Google provider settings when their integrations are built.
```

Never commit secrets, `.env` files with credentials, access tokens or refresh tokens. Keep server secrets on the backend. A browser-exposed Vite variable is **not** a secret.

## Proposed API boundaries

These are **target contracts**, not guaranteed existing endpoints:

|Method|Path|Responsibility|
|-|-|-|
|POST|`/auth/register`|Create customer account|
|POST|`/auth/login`|Authenticate customer|
|POST|`/auth/refresh`|Renew a session|
|POST|`/auth/logout`|End current session|
|GET|`/users/me`|Retrieve own profile|
|PATCH|`/users/me`|Update own profile|
|GET|`/restaurants`|List restaurants|
|GET|`/restaurants/{id}/menu-items`|Retrieve menu items|
|POST|`/orders`|Validate cart and create order|
|GET|`/orders`|Retrieve customer's orders|

## Security and data handling

* Validate registration and profile inputs in both React and FastAPI; **the backend is authoritative**.
* Hash passwords using a modern password hashing algorithm.
* Validate authentication and ownership on the server using `get\\\_current\\\_user`.
* Use secure refresh-token storage, expiry, rotation and revocation; protect cookie-based mutation endpoints against CSRF.
* Use generic login failure responses and consistent rate limiting.
* Recalculate order totals server-side and never trust browser-supplied prices.
* Keep mock payments clearly separate from any real payment provider.
* Make consumer and notification processing safe to repeat.

## Development workflow

1. Choose a ticket from the relevant epic.
2. Implement the backend contract and/or frontend component.
3. Add automated tests and validation/error cases.
4. Run available linters, type checks and builds.
5. Review access control and failure handling before merging.

### Definition of done

* \[ ] Requirements and acceptance criteria are met.
* \[ ] Functional and error cases are tested.
* \[ ] Backend authorisation is enforced where appropriate.
* \[ ] No secrets are committed.
* \[ ] Existing behaviour remains intact.
* \[ ] API contract and documentation are updated.

## Roadmap

* **Epic 1:** User model → registration → login → rate limiting → refresh/logout → Google login → profile management → integration tests.
* **Epic 2:** Restaurant listings → search and filtering → single-restaurant guest cart → item notes → integration with checkout authentication.
* **Epic 3:** Checkout validation → order creation/outbox → Kafka mock payment and retries → tracking consumer → notifications and order history.

## Contributing

Open an issue or use the project backlog to describe a feature or bug. Keep changes focused, document assumptions, include tests where appropriate and reference the related epic/story in pull requests.

## Licence

No licence has been specified. Add a `LICENSE` file before claiming that the repository is open source or defining reuse permissions.

