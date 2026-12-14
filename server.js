
require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

const crypto = require('crypto');

app.use(cors({
  origin: [
    'http://localhost:3000',
    process.env.FRONTEND_URL
  ].filter(Boolean)
}));app.use(express.json({ limit: '20kb' }));

// USER MODEL
const userSchema = new mongoose.Schema({
  fullName: {
    type: String,
    required: true,
    trim: true
  },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true
  },
  passwordHash: {
    type: String,
    required: true,
    select: false
  }
});

const User = mongoose.model('User', userSchema);

// WISH MODEL
const wishSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  productName: { type: String, required: true },
  currentPrice: { type: Number, required: true },
  expectedPrice: { type: Number, required: true },
  savedAmount: { type: Number, default: 0 },
  monthlySavings: { type: Number, default: 0 },
  imageUrl: { type: String, default: '' },
  productUrl: { type: String, default: '' }
});

const Wish = mongoose.model('Wish', wishSchema);


// GROUP GIFT MODEL
const groupGiftSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },

  shareToken: {
  type: String,
  unique: true,
  sparse: true
},

  name: {
    type: String,
    required: true,
    trim: true
  },

  price: {
    type: Number,
    required: true,
    min: 0.01
  },

  contributions: [
    {
      name: {
        type: String,
        required: true,
        trim: true
      },

      amount: {
        type: Number,
        required: true,
        min: 0.01
      }
    }
  ]
}, {
  timestamps: true
});

const GroupGift = mongoose.model('GroupGift', groupGiftSchema);


// CREATE TOKEN
function createToken(user) {
  return jwt.sign(
    { userId: user._id.toString() },
    process.env.JWT_SECRET,
    { expiresIn: '7d' }
  );
}

// AUTH MIDDLEWARE
function requireAuth(req, res, next) {
  const authorization = req.headers.authorization || '';
  const token = authorization.startsWith('Bearer ')
    ? authorization.slice(7)
    : '';

  if (!token) {
    return res.status(401).json({
      message: 'Please log in first.'
    });
  }

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch (error) {
    return res.status(401).json({
      message: 'Invalid or expired login.'
    });
  }
}

// SERVER CHECK
app.get('/', (req, res) => {
  res.send('Wish Lists Backend is running!');
});

// REGISTER
app.post('/api/auth/register', async (req, res) => {
  try {
    const { fullName, email, password } = req.body;

    if (
      typeof fullName !== 'string' ||
      typeof email !== 'string' ||
      typeof password !== 'string' ||
      !fullName.trim() ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ||
      password.length < 8
    ) {
      return res.status(400).json({
        message: 'Enter a name, valid email, and password of at least 8 characters.'
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const existingUser = await User.findOne({
      email: normalizedEmail
    });

    if (existingUser) {
      return res.status(409).json({
        message: 'This email is already registered.'
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const user = await User.create({
      fullName: fullName.trim(),
      email: normalizedEmail,
      passwordHash
    });

    res.status(201).json({
      token: createToken(user),
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email
      }
    });
  } catch (error) {
    console.error('Register error:', error.message);

    res.status(error.code === 11000 ? 409 : 500).json({
      message: error.code === 11000
        ? 'This email is already registered.'
        : 'Could not create account.'
    });
  }
});

// LOGIN
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      typeof email !== 'string' ||
      typeof password !== 'string'
    ) {
      return res.status(400).json({
        message: 'Enter your email and password.'
      });
    }

    const user = await User.findOne({
      email: email.trim().toLowerCase()
    }).select('+passwordHash');

    if (
      !user ||
      !(await bcrypt.compare(password, user.passwordHash))
    ) {
      return res.status(401).json({
        message: 'Incorrect email or password.'
      });
    }

    res.json({
      token: createToken(user),
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email
      }
    });
  } catch (error) {
    console.error('Login error:', error.message);

    res.status(500).json({
      message: 'Could not log in.'
    });
  }
});

// GET ONLY CURRENT USER'S WISHES
app.get('/api/wishes', requireAuth, async (req, res) => {
  try {
    const wishes = await Wish.find({
      userId: req.userId
    });

    res.json(wishes);
  } catch (error) {
    res.status(500).json({
      message: 'Failed to load wishes.'
    });
  }
});

// ADD WISH FOR CURRENT USER
app.post('/api/wishes', requireAuth, async (req, res) => {
  try {
    const {
      productName,
      currentPrice,
      expectedPrice,
      savedAmount,
      monthlySavings,
      imageUrl,
      productUrl
    } = req.body;

    const wish = await Wish.create({
      userId: req.userId,
      productName,
      currentPrice,
      expectedPrice,
      savedAmount,
      monthlySavings,
      imageUrl,
      productUrl
    });

    res.status(201).json(wish);
  } catch (error) {
    res.status(400).json({
      message: 'Failed to save wish.'
    });
  }
});


 // UPDATE ONLY CURRENT USER'S WISH
app.put('/api/wishes/:id', requireAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        message: 'Invalid wish ID.'
      });
    }

    const {
      productName,
      currentPrice,
      expectedPrice,
      savedAmount,
      monthlySavings,
      imageUrl,
      productUrl
    } = req.body;

    const updatedWish = await Wish.findOneAndUpdate(
      {
        _id: req.params.id,
        userId: req.userId
      },
      {
        productName,
        currentPrice,
        expectedPrice,
        savedAmount,
        monthlySavings,
        imageUrl,
        productUrl
      },
      {
        new: true,
        runValidators: true
      }
    );

    if (!updatedWish) {
      return res.status(404).json({
        message: 'Wish not found.'
      });
    }

    res.json(updatedWish);
  } catch (error) {
    console.error('Update wish error:', error.message);

    res.status(400).json({
      message: 'Failed to update wish.'
    });
  }
});


// DELETE ONLY CURRENT USER'S WISH
app.delete('/api/wishes/:id', requireAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        message: 'Invalid wish ID.'
      });
    }

    const deletedWish = await Wish.findOneAndDelete({
      _id: req.params.id,
      userId: req.userId
    });

    if (!deletedWish) {
      return res.status(404).json({
        message: 'Wish not found.'
      });
    }

    res.json({
      message: 'Wish deleted successfully.'
    });
  } catch (error) {
    res.status(500).json({
      message: 'Failed to delete wish.'
    });
  }
});


// ===============================
// GROUP GIFTS ROUTES
// ===============================

// Get all group gifts for the logged-in user
app.get('/api/group-gifts', requireAuth, async (req, res) => {
  try {
    const gifts = await GroupGift.find({ userId: req.userId }).sort({
      createdAt: -1
    });

    res.json(gifts);
  } catch (error) {
    res.status(500).json({ message: 'Failed to load group gifts' });
  }
});

// Create a new group gift
app.post('/api/group-gifts', requireAuth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const price = Number(req.body.price);

    if (!name || !Number.isFinite(price) || price <= 0) {
      return res.status(400).json({
        message: 'Please enter a valid gift name and price'
      });
    }

    const gift = await GroupGift.create({
      userId: req.userId,
      name,
      price,
      contributions: []
    });

    res.status(201).json(gift);
  } catch (error) {
    res.status(500).json({ message: 'Failed to create group gift' });
  }
});

// Create a private sharing link for a group gift
app.post('/api/group-gifts/:id/share', requireAuth, async (req, res) => {
  try {
    const gift = await GroupGift.findOne({
      _id: req.params.id,
      userId: req.userId
    });

    if (!gift) {
      return res.status(404).json({
        message: 'Group gift not found'
      });
    }

    if (!gift.shareToken) {
      gift.shareToken = crypto.randomBytes(24).toString('hex');
      await gift.save();
    }

    res.json({
      shareToken: gift.shareToken
    });

  } catch (error) {
    console.error('Share link error:', error);
    res.status(500).json({
      message: 'Failed to create share link'
    });
  }
});

// Public route: view a group gift without logging in
app.get('/api/public/group-gifts/:shareToken', async (req, res) => {
  try {
    const gift = await GroupGift.findOne({
      shareToken: req.params.shareToken
    }).select('name price contributions createdAt');

    if (!gift) {
      return res.status(404).json({
        message: 'Group gift not found'
      });
    }

    res.json(gift);

  } catch (error) {
    console.error('Public gift error:', error);
    res.status(500).json({
      message: 'Failed to load group gift'
    });
  }
});


// Public route: add a contribution without logging in
app.post('/api/public/group-gifts/:shareToken/contributions', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const amount = Number(req.body.amount);

    if (!name || !Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({
        message: 'Please enter a valid name and contribution amount'
      });
    }

    const gift = await GroupGift.findOne({
      shareToken: req.params.shareToken
    });

    if (!gift) {
      return res.status(404).json({
        message: 'Group gift not found'
      });
    }

    const totalContributions = gift.contributions.reduce(
      (total, contribution) => total + contribution.amount,
      0
    );

    
const remainingAmount = Math.max(
  0,
  Number(gift.price) - totalContributions
);

if (remainingAmount <= 0) {
  return res.status(400).json({
    message: 'This gift has already reached its goal'
  });
}

if (amount > remainingAmount) {
  return res.status(400).json({
    message: `The remaining amount is ${remainingAmount.toFixed(2)} OMR`
  });
}


    gift.contributions.push({
      name,
      amount
    });

    await gift.save();

    res.status(201).json({
      message: 'Contribution added successfully',
      gift
    });

  } catch (error) {
    console.error('Public contribution error:', error);
    res.status(500).json({
      message: 'Failed to add contribution'
    });
  }
});

// Add a contribution to a group gift
app.post('/api/group-gifts/:id/contributions', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const name = String(req.body.name || '').trim();
    const amount = Number(req.body.amount);

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid gift ID' });
    }

    if (!name || !Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({
        message: 'Please enter a valid name and amount'
      });
    }

    const gift = await GroupGift.findOne({
      _id: id,
      userId: req.userId
    });

    if (!gift) {
      return res.status(404).json({ message: 'Gift not found' });
    }

    const collected = gift.contributions.reduce(
      (sum, item) => sum + item.amount,
      0
    );

    if (collected + amount > gift.price) {
      return res.status(400).json({
        message: 'Contribution exceeds the remaining gift amount'
      });
    }

    gift.contributions.push({ name, amount });
    await gift.save();

    res.json(gift);
  } catch (error) {
    res.status(500).json({ message: 'Failed to add contribution' });
  }
});

// Delete a contribution
app.delete(
  '/api/group-gifts/:id/contributions/:contributionId',
  requireAuth,
  async (req, res) => {
    try {
      const { id, contributionId } = req.params;

      if (
        !mongoose.Types.ObjectId.isValid(id) ||
        !mongoose.Types.ObjectId.isValid(contributionId)
      ) {
        return res.status(400).json({ message: 'Invalid ID' });
      }

      const gift = await GroupGift.findOne({
        _id: id,
        userId: req.userId
      });

      if (!gift) {
        return res.status(404).json({ message: 'Gift not found' });
      }

      const contribution = gift.contributions.id(contributionId);

      if (!contribution) {
        return res.status(404).json({
          message: 'Contribution not found'
        });
      }

      contribution.deleteOne();
      await gift.save();

      res.json(gift);
    } catch (error) {
      res.status(500).json({ message: 'Failed to delete contribution' });
    }
  }
);


app.put('/api/group-gifts/:id', requireAuth, async (req, res) => {
  try {
    const { name, price } = req.body;

    if (!name || !name.trim() || !Number.isFinite(Number(price)) || Number(price) <= 0) {
      return res.status(400).json({
        message: 'Please enter a valid gift name and price'
      });
    }

    const updatedGift = await GroupGift.findOneAndUpdate(
      {
        _id: req.params.id,
        userId: req.userId
      },
      {
        $set: {
          name: name.trim(),
          price: Number(price)
        }
      },
      {
        new: true,
        runValidators: true
      }
    );

    if (!updatedGift) {
      return res.status(404).json({
        message: 'Group gift not found'
      });
    }

    res.json(updatedGift);

  } catch (error) {
    console.error('Update group gift error:', error);
    res.status(500).json({
      message: 'Error updating group gift'
    });
  }
});


// Delete a group gift
app.delete('/api/group-gifts/:id', requireAuth, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: 'Invalid gift ID' });
    }

    const gift = await GroupGift.findOneAndDelete({
      _id: req.params.id,
      userId: req.userId
    });

    if (!gift) {
      return res.status(404).json({ message: 'Gift not found' });
    }

    res.json({ message: 'Group gift deleted successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Failed to delete group gift' });
  }
});


// Savings advice is calculated locally in the React frontend.

const PORT = process.env.PORT || 5000;

async function startServer() {
  try {
    if (!process.env.MONGO_URI || !process.env.JWT_SECRET) {
      throw new Error('MONGO_URI or JWT_SECRET is missing in .env');
    }

    await mongoose.connect(process.env.MONGO_URI);

    console.log('MongoDB connected successfully!');

    app.listen(PORT, () => {
      console.log(`Server running on http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error('Server startup failed:', error.message);
  }
}

startServer();
