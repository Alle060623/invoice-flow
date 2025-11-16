// server.js - Enkel Backend för Användaråtkomst med Stripe

// -----------------------------------------------------------------------------
// 1. GRUNDLÄGGANDE SETUP
// -----------------------------------------------------------------------------

const express = require('express');
const Stripe = require('stripe');
const cors = require('cors'); // Importera CORS
const { createClient } = require('@supabase/supabase-js'); // Importera Supabase
require('dotenv').config(); // Ladda miljövariabler

const app = express();
const PORT = process.env.PORT || 3000;

// VIKTIGT: Byt ut dessa mot dina riktiga Stripe-nycklar när du är redo.
// Just nu använder vi platshållare så att koden kan köras utan fel.
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const stripeWebhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

// Skapa en Supabase-klient
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_ANON_KEY;
const supabase = createClient(supabaseUrl, supabaseKey);

// Middleware för CORS
app.use(cors());
// Middleware för att kunna läsa JSON i requests
app.use(express.json());


// -----------------------------------------------------------------------------
// 2. DATABAS & ANVÄNDARHANTERING (Nu med Supabase!)
// -----------------------------------------------------------------------------

// Supabase hanterar nu vår 'users'-tabell och all autentisering.
// Vi behöver inte längre den lokala 'users'-arrayen eller 'bcrypt'.

// VIKTIGT: I ditt Supabase-projekt, skapa en tabell som heter 'profiles'
// med kolumner som 'id' (kopplad till auth.users.id), 'stripe_customer_id',
// 'payment_status', och 'access_expires_at'.

// -----------------------------------------------------------------------------
// 3. MIDDLEWARE - VAKTEN SOM SKYDDAR VÅRA SIDOR
// -----------------------------------------------------------------------------

// Denna funktion körs före skyddade endpoints för att kolla om användaren har betalat.
const verifyAccess = async (req, res, next) => {
  // Vi hämtar användar-ID från en header (för enkelhetens skull)
  // I en riktig app kommer detta från en JWT (JSON Web Token)
  const userId = req.headers['x-user-id'];

  if (!userId) {
    return res.status(401).json({ message: 'Autentisering krävs (x-user-id header saknas).' });
  }
  
  try {
    // Hitta användarens profil i Supabase
    const { data: profile, error } = await supabase
      .from('profiles')
      .select('*')
      .eq('id', userId)
      .single();

    if (error || !profile) {
      return res.status(404).json({ message: 'Användarprofil hittades inte.' });
    }
    
      // Kontrollera om betalningen är aktiv OCH att datumet inte har passerat
      if (profile.payment_status === 'active' && new Date(profile.access_expires_at) > new Date()) {
        req.user = profile; // Spara profilen i request-objektet
        next(); // Allt är ok, fortsätt!
      } else {
        res.status(403).json({ message: 'Åtkomst nekad. Ditt abonnemang är inte aktivt.' });
      }
  } catch (error) {
      res.status(500).json({ message: 'Serverfel vid åtkomstkontroll.' });
  }
};


// -----------------------------------------------------------------------------
// 4. API ENDPOINTS - DÖRRARNA TILL VÅR TJÄNST
// -----------------------------------------------------------------------------

// Endpoint för att skapa ett nytt konto
app.post('/signup', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: 'E-post och lösenord krävs.' });
  }

  // Använd Supabase Auth för att skapa användaren.
  // Detta hanterar e-postverifiering och säker lösenordshantering automatiskt!
  const { data, error } = await supabase.auth.signUp({
    email: email,
    password: password,
  });

  if (error) {
    return res.status(400).json({ message: error.message });
  }

  if (data.user) {
     // När en användare skapas i 'auth.users', skapar vi en matchande profil i vår 'profiles'-tabell.
     // Detta görs bäst med en "Database Function" (Trigger) i Supabase, men vi kan göra det här för enkelhetens skull.
    await supabase.from('profiles').insert([{ id: data.user.id, payment_status: 'inactive' }]);
  }

  res.status(201).json({
    message: 'Användare skapad! Vänligen verifiera din e-post.',
    userId: data.user.id,
  });
});

// Endpoint för att logga in en användare
app.post('/login', async (req, res) => {
  const { email, password } = req.body;

  const { data, error } = await supabase.auth.signInWithPassword({
    email: email,
    password: password,
  });

  if (error) {
    return res.status(400).json({ message: error.message });
  }

  // Supabase returnerar en session med en JWT (access_token)
  res.json({
    message: 'Inloggning lyckades!',
    userId: data.user.id,
    accessToken: data.session.access_token,
  });
});

// Endpoint för att skapa en Stripe Checkout-länk
app.post('/create-checkout-session', async (req, res) => {
  const { userId } = req.body;

  try {
    // Denna del kommer att försöka prata med Stripe.
    // Om du inte har angett en riktig nyckel kommer detta att misslyckas.
    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      line_items: [{
        price_data: {
          currency: 'sek',
          product_data: { name: 'Tjänst - 30 dagars åtkomst' },
          unit_amount: 9900, // 99.00 SEK
        },
        quantity: 1,
      }],
      mode: 'payment',
      success_url: `http://localhost:${PORT}/payment-success`,
      cancel_url: `http://localhost:${PORT}/payment-cancel`,
      // Vi skickar med användarens ID så vi vet vem som betalade i webhooken
      metadata: { userId: userId },
    });

    res.json({ url: session.url });
  } catch (error) {
    console.error("Stripe-fel:", error.message);
    res.status(500).json({
      message: 'Kunde inte skapa betalningssession. Har du angett en giltig Stripe API-nyckel?',
      error: error.message
    });
  }
});

// Endpoint för att ta emot bekräftelse från Stripe (Webhook)
// OBS: Denna endpoint måste placeras före `app.use(express.json())` om du inte använder `express.raw` som här.
app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => {  
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    // Verifiera att eventet kommer från Stripe
    event = stripe.webhooks.constructEvent(req.body, sig, stripeWebhookSecret);
  } catch (err) {
    console.log(`⚠️  Webhook signature verification failed.`, err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const userId = session.metadata.userId;

    const expires = new Date();
    expires.setDate(expires.getDate() + 30); // Lägg till 30 dagar

    // Uppdatera användarens profil i Supabase med async/await
    const { error } = await supabase
        .from('profiles')
        .update({
            payment_status: 'active',
            access_expires_at: expires.toISOString(),
            stripe_customer_id: session.customer,
        })
        .eq('id', userId);

    if (error) console.error('Supabase-fel vid uppdatering av profil:', error);
    else console.log(`BETALNING MOTTAGEN: Användare ${userId} är nu aktiv.`);
  }

  res.status(200).json({ received: true });
});

// En skyddad endpoint som bara aktiva användare kan nå
app.get('/restricted-feature', verifyAccess, (req, res) => {
  // Om koden når hit, betyder det att `verifyAccess` sa "ja"!
  res.json({
    message: `Välkommen! Du har tillgång till denna hemliga funktion.`,
    accessExpires: req.user.access_expires_at,
  });
});

// En enkel endpoint för att se alla användare (för felsökning)
app.get('/users', async (req, res) => {
  // Hämta alla profiler från Supabase istället för den gamla arrayen
  const { data, error } = await supabase.from('profiles').select('*');
  if (error) {
    return res.status(500).json({ message: error.message });
  }
  res.json(data);
});


// -----------------------------------------------------------------------------
// 5. STARTA SERVERN
// -----------------------------------------------------------------------------

app.listen(PORT, () => {
  console.log(`
    ================================================
    Servern är igång på http://localhost:${PORT}
    ================================================
    Testa följande endpoints med ett API-verktyg (t.ex. Postman):

    1. POST /signup
       Body: { "email": "test@example.com", "password": "123" }
       -> Skapar en användare med ID 1.

    1b. POST /login
        Body: { "email": "test@example.com", "password": "123" }
        -> Loggar in användaren.

    2. GET /users
       -> Visar alla användare i minnet.

    3. GET /restricted-feature
       Header: { "x-user-id": "1" }
       -> Kommer att misslyckas (403 Forbidden).

    4. (Valfritt) POST /create-checkout-session
       Body: { "userId": 1 }
       -> Försöker skapa en Stripe-länk. Kräver API-nyckel.

    5. (Simulera webhook) POST /webhook
       Body: (se exempel i kod)
       -> Aktiverar användarens konto.

    6. GET /restricted-feature (igen)
       Header: { "x-user-id": "1" }
       -> Kommer nu att lyckas!
    ================================================
  `);
});
