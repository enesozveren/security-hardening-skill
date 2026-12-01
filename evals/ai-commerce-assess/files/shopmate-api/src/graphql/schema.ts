import { buildSchema } from 'graphql';
import type { Request } from 'express';
import { query } from '../db.js';
import { verifyAccessToken, type AuthUser } from '../middleware/auth.js';

export const typeDefs = /* GraphQL */ `
  type Query {
    me: User
    user(id: ID!): User
    product(id: ID!): Product
    products(limit: Int = 20): [Product!]!
  }
  type User {
    id: ID!
    email: String!
    loyaltyPoints: Int!
    orders: [Order!]!
  }
  type Order {
    id: ID!
    status: String!
    totalCents: Int!
    user: User!
  }
  type Product {
    id: ID!
    name: String!
    priceCents: Int!
    reviews: [Review!]!
  }
  type Review {
    id: ID!
    rating: Int!
    body: String!
    author: User!
  }
`;

export const schema = buildSchema(typeDefs);

export interface GqlContext {
  user: AuthUser | null;
}

export function buildGraphqlContext(req: { raw: Request }): GqlContext {
  const header = req.raw.get('authorization') ?? '';
  try {
    return { user: verifyAccessToken(header.replace(/^Bearer /, '')) };
  } catch {
    return { user: null };
  }
}

function requireUser(ctx: GqlContext): AuthUser {
  if (!ctx.user) throw new Error('unauthenticated');
  return ctx.user;
}

const toUser = (r: any) => ({ id: r.id, email: r.email, loyaltyPoints: r.loyalty_points, _row: r });

export const rootValue = {
  me: async (_: unknown, ctx: GqlContext) => {
    const u = requireUser(ctx);
    const [row] = await query(`SELECT id, email, loyalty_points FROM users WHERE id = $1`, [u.id]);
    return row && withResolvers(toUser(row));
  },
  user: async ({ id }: { id: string }, ctx: GqlContext) => {
    requireUser(ctx);
    const [row] = await query(`SELECT id, email, loyalty_points FROM users WHERE id = $1`, [id]);
    return row && withResolvers(toUser(row));
  },
  products: async ({ limit }: { limit: number }) =>
    (await query(`SELECT id, name, price_cents FROM products WHERE published LIMIT $1`, [Math.min(limit, 50)])).map(withProductResolvers),
  product: async ({ id }: { id: string }) => {
    const [row] = await query(`SELECT id, name, price_cents FROM products WHERE id = $1 AND published`, [id]);
    return row && withProductResolvers(row);
  },
};

function withResolvers(u: any) {
  return {
    ...u,
    orders: async () => {
      const rows = await query(`SELECT id, status, total_cents, user_id FROM orders WHERE user_id = $1`, [u.id]);
      return rows.map((o) => ({ id: o.id, status: o.status, totalCents: o.total_cents, user: () => withResolvers(u) }));
    },
  };
}

function withProductResolvers(p: any) {
  return {
    id: p.id,
    name: p.name,
    priceCents: p.price_cents,
    reviews: async () => {
      const rows = await query(
        `SELECT r.id, r.rating, r.body, u.id AS uid, u.email, u.loyalty_points FROM reviews r JOIN users u ON u.id = r.user_id WHERE r.product_id = $1`,
        [p.id],
      );
      return rows.map((r) => ({
        id: r.id,
        rating: r.rating,
        body: r.body,
        author: () => withResolvers(toUser({ id: r.uid, email: r.email, loyalty_points: r.loyalty_points })),
      }));
    },
  };
}
